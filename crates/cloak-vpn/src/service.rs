//! Starting cloak-vpn at boot: a systemd unit (Linux), a launchd daemon
//! (macOS) or a Windows service, all running `up` in the foreground from
//! this same program.
//!
//! With them comes the boot-time block: nftables and pf rules don't
//! survive a restart, so between boot and cloak being up everything would
//! go out directly. A second unit (Linux: ordered before the network
//! starts) or launchd job (macOS: run at load, as early as launchd starts
//! daemons) runs `service hold`, which puts the kill switch up on its own
//! if the configuration has it on; cloak replaces it with its full rules
//! when it comes up, and `cloak down` lifts it. Windows' filters are
//! persistent already, and stay when Windows shuts down.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use tokio::sync::Notify;

pub const NAME: &str = "cloak-vpn";

/// Set when the service manager asks the daemon to stop (Windows).
pub fn stop_requested() -> &'static Notify {
    static STOP: OnceLock<Notify> = OnceLock::new();
    STOP.get_or_init(Notify::new)
}

/// Whether the daemon is stopping because the computer is shutting down
/// (not because someone turned the VPN off): the kill switch then stays,
/// so nothing gets out while the system goes down or, on Windows, as it
/// boots again.
pub fn system_shutting_down() -> bool {
    #[cfg(target_os = "linux")]
    return crate::system::command("systemctl")
        .arg("is-system-running")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "stopping");
    #[cfg(target_os = "macos")]
    return false;
    #[cfg(windows)]
    return imp::SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst);
}

/// The command line the service manager starts: this program, the
/// arguments that reach cloak-vpn's command line, the configuration file,
/// then `tail`.
fn command_line(reexec: &[&str], config: &Path, tail: &[&str]) -> Result<Vec<String>, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let mut args = vec![exe.to_string_lossy().into_owned()];
    args.extend(reexec.iter().map(|s| s.to_string()));
    args.push("--config".into());
    args.push(config.to_string_lossy().into_owned());
    args.extend(tail.iter().map(|s| s.to_string()));
    Ok(args)
}

/// Where the root service's copy of this program lives: a folder only root
/// can change, unlike where `cargo install` puts it.
#[cfg(target_os = "linux")]
const PROGRAM_DIR: &str = "/usr/local/libexec/cloak";
#[cfg(target_os = "macos")]
const PROGRAM_DIR: &str = "/Library/PrivilegedHelperTools/cloak";

/// [`command_line`], with this program copied to [`PROGRAM_DIR`] first and
/// the copy run instead.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn installed_command_line(
    reexec: &[&str],
    config: &Path,
    tail: &[&str],
) -> Result<Vec<String>, String> {
    let mut args = command_line(reexec, config, tail)?;
    let copy = crate::folders::install_program(Path::new(&args[0]), Path::new(PROGRAM_DIR))?;
    args[0] = copy.to_string_lossy().into_owned();
    Ok(args)
}

fn absolute(config: &Path) -> PathBuf {
    std::path::absolute(config).unwrap_or_else(|_| config.to_path_buf())
}

#[cfg(unix)]
fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let out = crate::system::command(program)
        .args(args)
        .output()
        .map_err(|e| format!("running {program}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// macOS's service log.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const LOG: &str = "/var/log/cloak-vpn.log";
// The boot-time block's launchd label (macOS) and unit name (Linux).
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
use crate::rescue::HOLD_LABEL;

/// The boot-time block's unit: `exec` (`service hold`) runs before the
/// network starts, after anything that loads a whole firewall ruleset
/// (which would flush cloak's table), as distributions' own nftables
/// units do.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hold_unit(exec: &str) -> String {
    format!(
        "# Written by `cloak service install`; `cloak service uninstall` removes it.\n\
         # Blocks traffic around the VPN from boot until cloak-vpn is up\n\
         # (only if vpn.toml has the kill switch on); `cloak down` lifts it.\n\
         [Unit]\n\
         Description=cloak-vpn: kill switch from boot until the VPN is up\n\
         DefaultDependencies=no\n\
         Wants=network-pre.target\n\
         Before=network-pre.target shutdown.target\n\
         After=local-fs.target nftables.service firewalld.service iptables.service ip6tables.service\n\
         Conflicts=shutdown.target\n\n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         ExecStart={exec}\n\n\
         [Install]\n\
         WantedBy=sysinit.target\n"
    )
}

/// A launchd job running `args` once at load (at boot), with no
/// restarts: the boot-time block.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn hold_plist(args: &[String]) -> String {
    let args: String = args
        .iter()
        .map(|a| format!("    <string>{}</string>\n", xml(a)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \x20 <key>Label</key>\n  <string>{HOLD_LABEL}</string>\n\
         \x20 <key>ProgramArguments</key>\n  <array>\n{args}  </array>\n\
         \x20 <key>RunAtLoad</key>\n  <true/>\n\
         \x20 <key>LaunchOnlyOnce</key>\n  <true/>\n\
         \x20 <key>StandardOutPath</key>\n  <string>{LOG}</string>\n\
         \x20 <key>StandardErrorPath</key>\n  <string>{LOG}</string>\n\
         </dict>\n</plist>\n"
    )
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;

    const UNIT: &str = "/etc/systemd/system/cloak-vpn.service";
    /// The boot-time block.
    pub(super) const HOLD_UNIT: &str = "/etc/systemd/system/cloak-vpn-killswitch.service";

    /// Quotes for a systemd command line.
    fn quote(arg: &str) -> String {
        if arg.contains(|c: char| c.is_whitespace() || c == '"' || c == '\\') {
            format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            arg.to_string()
        }
    }

    pub fn install(reexec: &[&str], config: &Path) -> Result<String, String> {
        let base = installed_command_line(reexec, &absolute(config), &[])?;
        let line = |tail: &[&str]| -> Result<String, String> {
            Ok(base
                .iter()
                .map(String::as_str)
                .chain(tail.iter().copied())
                .map(quote)
                .collect::<Vec<_>>()
                .join(" "))
        };
        let unit = format!(
            "# Written by `cloak service install`; `cloak service uninstall` removes it.\n\
             [Unit]\n\
             Description=cloak-vpn: the whole system through rotating VPN tunnels\n\
             Wants=network-online.target\n\
             After=network-online.target\n\n\
             [Service]\n\
             ExecStart={}\n\
             ExecReload={}\n\
             Restart=on-failure\n\
             RestartSec=5\n\n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            line(&["up", "--foreground"])?,
            line(&["reload"])?,
        );
        std::fs::write(UNIT, unit).map_err(|e| format!("{UNIT}: {e}"))?;
        std::fs::write(HOLD_UNIT, hold_unit(&line(&["service", "hold"])?))
            .map_err(|e| format!("{HOLD_UNIT}: {e}"))?;
        run("systemctl", &["daemon-reload"])?;
        run("systemctl", &["enable", "cloak-vpn-killswitch.service"])?;
        run("systemctl", &["enable", "cloak-vpn.service"])?;
        // Restarted, so a reinstall runs the copy just made.
        run("systemctl", &["restart", "cloak-vpn.service"])?;
        Ok(format!(
            "installed {UNIT}: cloak-vpn is running from {PROGRAM_DIR} and starts at boot \
             (after upgrading cloak, run this again)"
        ))
    }

    pub fn uninstall() -> Result<String, String> {
        if !Path::new(UNIT).exists() {
            return Ok("cloak-vpn isn't installed as a service".into());
        }
        let _ = run("systemctl", &["disable", "--now", "cloak-vpn.service"]);
        let _ = run("systemctl", &["disable", "cloak-vpn-killswitch.service"]);
        std::fs::remove_file(UNIT).map_err(|e| format!("{UNIT}: {e}"))?;
        if Path::new(HOLD_UNIT).exists() {
            std::fs::remove_file(HOLD_UNIT).map_err(|e| format!("{HOLD_UNIT}: {e}"))?;
        }
        run("systemctl", &["daemon-reload"])?;
        let _ = std::fs::remove_dir_all(PROGRAM_DIR);
        Ok("removed the cloak-vpn service".into())
    }

    pub fn installed() -> bool {
        Path::new(UNIT).exists()
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;

    const PLIST: &str = "/Library/LaunchDaemons/cloak-vpn.plist";
    const HOLD_PLIST: &str = "/Library/LaunchDaemons/cloak-vpn-killswitch.plist";

    pub fn install(reexec: &[&str], config: &Path) -> Result<String, String> {
        let args = installed_command_line(reexec, &absolute(config), &["up", "--foreground"])?;
        let args: String = args
            .iter()
            .map(|a| format!("    <string>{}</string>\n", xml(a)))
            .collect();
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n<dict>\n\
             \x20 <key>Label</key>\n  <string>{NAME}</string>\n\
             \x20 <key>ProgramArguments</key>\n  <array>\n{args}  </array>\n\
             \x20 <key>RunAtLoad</key>\n  <true/>\n\
             \x20 <key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n\
             \x20 <key>StandardOutPath</key>\n  <string>{LOG}</string>\n\
             \x20 <key>StandardErrorPath</key>\n  <string>{LOG}</string>\n\
             </dict>\n</plist>\n"
        );
        // Not loaded now (it would put the kill switch up before cloak is
        // running): launchd loads it at the next boot.
        let hold = installed_command_line(reexec, &absolute(config), &["service", "hold"])?;
        std::fs::write(HOLD_PLIST, hold_plist(&hold)).map_err(|e| format!("{HOLD_PLIST}: {e}"))?;
        let _ = run("launchctl", &["bootout", &format!("system/{NAME}")]);
        std::fs::write(PLIST, plist).map_err(|e| format!("{PLIST}: {e}"))?;
        // launchd appends to it; made first so only root can read it (it
        // names the sites you visit).
        crate::folders::private_file(Path::new(LOG), None)?;
        run("launchctl", &["bootstrap", "system", PLIST])?;
        Ok(format!(
            "installed {PLIST}: cloak-vpn is running from {PROGRAM_DIR} and starts at boot \
             (logs in {LOG}; after upgrading cloak, run this again)"
        ))
    }

    pub fn uninstall() -> Result<String, String> {
        if !Path::new(PLIST).exists() {
            return Ok("cloak-vpn isn't installed as a service".into());
        }
        let _ = run("launchctl", &["bootout", &format!("system/{NAME}")]);
        let _ = run("launchctl", &["bootout", &format!("system/{HOLD_LABEL}")]);
        std::fs::remove_file(PLIST).map_err(|e| format!("{PLIST}: {e}"))?;
        if Path::new(HOLD_PLIST).exists() {
            std::fs::remove_file(HOLD_PLIST).map_err(|e| format!("{HOLD_PLIST}: {e}"))?;
        }
        let _ = std::fs::remove_dir_all(PROGRAM_DIR);
        Ok("removed the cloak-vpn service".into())
    }

    pub fn installed() -> bool {
        Path::new(PLIST).exists()
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsString;
    use std::time::Duration;
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
        ServiceManager::local_computer(None::<&str>, access)
            .map_err(|e| format!("opening the service manager: {e}"))
    }

    /// The DLL the TUN device needs, next to the program.
    const WINTUN: &str = "wintun.dll";

    /// Set when Windows is shutting down (not when the service is stopped).
    pub static SHUTTING_DOWN: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Stops the service if it's running, and waits until it has.
    fn stop(m: &ServiceManager) -> Result<(), String> {
        let Ok(s) = m.open_service(NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) else {
            return Ok(());
        };
        if s.query_status()
            .is_ok_and(|st| st.current_state != ServiceState::Stopped)
        {
            let _ = s.stop();
            for _ in 0..300 {
                if s.query_status()
                    .is_ok_and(|st| st.current_state == ServiceState::Stopped)
                {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            return Err("the running cloak-vpn service didn't stop".into());
        }
        Ok(())
    }

    /// Copies `from` into `dir` (whose access it inherits), replacing what
    /// was there.
    fn copy_into(from: &Path, dir: &Path) -> Result<PathBuf, String> {
        let name = from.file_name().ok_or("no file name")?;
        let to = dir.join(name);
        let mut tmp = to.as_os_str().to_owned();
        tmp.push(".new");
        let tmp = PathBuf::from(tmp);
        std::fs::copy(from, &tmp)
            .and_then(|_| std::fs::rename(&tmp, &to))
            .map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("copying {} to {}: {e}", from.display(), dir.display())
            })?;
        Ok(to)
    }

    /// Copies this program and wintun.dll to %ProgramFiles%\cloak, which
    /// only administrators can change, and returns the copy. The service
    /// runs as SYSTEM: run from a folder its user can write to (Downloads),
    /// that user could swap in their own program or DLL.
    fn install_program(m: &ServiceManager, exe: &Path) -> Result<PathBuf, String> {
        let dir = crate::folders::program_files();
        crate::folders::secure_tree(&dir, crate::folders::READABLE)?;
        let from = exe.parent().ok_or("can't tell where this program is")?;
        let dll = from.join(WINTUN);
        let same = |a: &Path, b: &Path| a.canonicalize().ok() == b.canonicalize().ok();
        if same(from, &dir) {
            // Already the installed copy.
        } else if !dll.is_file() {
            return Err(format!(
                "{} is missing: download Wintun from https://www.wintun.net and put \
                 wintun.dll for your architecture next to {}",
                dll.display(),
                exe.display()
            ));
        } else {
            // The running service holds the old copy open.
            stop(m)?;
            copy_into(&dll, &dir)?;
            copy_into(exe, &dir)?;
        }
        if !dir.join(WINTUN).is_file() {
            return Err(format!("{} is missing", dir.join(WINTUN).display()));
        }
        // What was copied is checked as the folder is.
        crate::folders::secure_tree(&dir, crate::folders::READABLE)?;
        Ok(dir.join(exe.file_name().ok_or("no file name")?))
    }

    pub fn install(reexec: &[&str], config: &Path) -> Result<String, String> {
        let mut args = command_line(reexec, &absolute(config), &["service", "run"])?;
        let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        let exe = install_program(&m, Path::new(&args.remove(0)))?;
        let info = ServiceInfo {
            name: NAME.into(),
            display_name: "cloak VPN".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe.clone(),
            launch_arguments: args.into_iter().map(OsString::from).collect(),
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };
        let access =
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
        let service = match m.create_service(&info, access) {
            Ok(s) => s,
            Err(_) => {
                // Already there: point it at this program.
                let s = m
                    .open_service(NAME, access)
                    .map_err(|e| format!("creating the service: {e}"))?;
                s.change_config(&info)
                    .map_err(|e| format!("updating the service: {e}"))?;
                s
            }
        };
        let _ = service.set_description(
            "Sends this computer's traffic through rotating VPN tunnels, with ad blocking.",
        );
        // Restart after a crash.
        let _ = service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(5),
                };
                3
            ]),
        });
        if service
            .query_status()
            .map(|s| s.current_state != ServiceState::Running)
            .unwrap_or(true)
        {
            service
                .start::<&str>(&[])
                .map_err(|e| format!("starting the service: {e}"))?;
        }
        Ok(format!(
            "installed the cloak-vpn service: it's running and starts at boot, from {}",
            exe.display()
        ))
    }

    pub fn uninstall() -> Result<String, String> {
        let m = manager(ServiceManagerAccess::CONNECT)?;
        let Ok(service) = m.open_service(
            NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        ) else {
            return Ok("cloak-vpn isn't installed as a service".into());
        };
        let _ = stop(&m);
        service
            .delete()
            .map_err(|e| format!("removing the service: {e}"))?;
        // A crashed service would have left its kill switch on.
        crate::system::remove_kill_switch()
            .map_err(|e| format!("removing the kill switch: {e}"))?;
        Ok("removed the cloak-vpn service".into())
    }

    pub fn installed() -> bool {
        manager(ServiceManagerAccess::CONNECT)
            .and_then(|m| {
                m.open_service(NAME, ServiceAccess::QUERY_STATUS)
                    .map_err(|e| e.to_string())
            })
            .is_ok()
    }

    /// The command line `service run` hands over, read in the service's
    /// main function.
    static MAIN: OnceLock<Box<dyn Fn() -> Result<(), String> + Send + Sync>> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_args: Vec<OsString>) {
        let status = |state, exit: u32| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: 0,
            wait_hint: Duration::from_secs(20),
            process_id: None,
        };
        let handler = |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if matches!(control, ServiceControl::Shutdown) {
                    SHUTTING_DOWN.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                stop_requested().notify_one();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(handle) = service_control_handler::register(NAME, handler) else {
            return;
        };
        let _ = handle.set_service_status(status(ServiceState::Running, 0));
        let result = MAIN.get().map(|run| run()).unwrap_or(Ok(()));
        if let Err(e) = &result {
            tracing::error!("{e}");
        }
        let _ = handle.set_service_status(status(
            ServiceState::Stopped,
            if result.is_ok() { 0 } else { 1 },
        ));
    }

    /// Runs as the service the service manager started: `run` until it's
    /// asked to stop.
    pub fn run_service(
        run: impl Fn() -> Result<(), String> + Send + Sync + 'static,
    ) -> Result<(), String> {
        let _ = MAIN.set(Box::new(run));
        service_dispatcher::start(NAME, ffi_service_main).map_err(|e| {
            format!("this is for the Windows service manager (use `cloak up` instead): {e}")
        })
    }
}

#[cfg(windows)]
pub use imp::run_service;
pub use imp::{install, installed, uninstall};

#[cfg(test)]
mod tests {
    use super::*;

    /// The boot-time block runs before the network starts, after whole-
    /// ruleset loaders that would flush cloak's table, and isn't stopped
    /// (or undone) at shutdown.
    #[test]
    fn hold_unit_runs_before_the_network() {
        let u = hold_unit(
            "/usr/local/libexec/cloak/cloak vpn --config /etc/cloak/vpn.toml service hold",
        );
        assert!(u.contains("\nBefore=network-pre.target"), "{u}");
        assert!(u.contains("\nWants=network-pre.target\n"));
        assert!(u.contains("\nDefaultDependencies=no\n"));
        assert!(u.contains("nftables.service firewalld.service"));
        assert!(u.contains("\nType=oneshot\nRemainAfterExit=yes\n"));
        assert!(u.contains("\nExecStart=/usr/local/libexec/cloak/cloak vpn --config /etc/cloak/vpn.toml service hold\n"));
        assert!(!u.contains("ExecStop"));
        assert!(u.contains("\nWantedBy=sysinit.target\n"));
        // The name `cloak help kill-switch` gives for disabling it.
        #[cfg(target_os = "linux")]
        assert!(imp::HOLD_UNIT.ends_with(&format!("/{HOLD_LABEL}.service")));
    }

    #[test]
    fn hold_plist_runs_once_at_load() {
        let p = hold_plist(&[
            "/Library/PrivilegedHelperTools/cloak/cloak".into(),
            "vpn".into(),
            "--config".into(),
            "/etc/cloak/a&b.toml".into(),
            "service".into(),
            "hold".into(),
        ]);
        assert!(p.contains("<string>cloak-vpn-killswitch</string>"), "{p}");
        assert!(p.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(p.contains("<key>LaunchOnlyOnce</key>\n  <true/>"));
        assert!(!p.contains("KeepAlive"));
        assert!(p.contains("<string>/etc/cloak/a&amp;b.toml</string>"));
        assert!(p.contains("<string>service</string>\n    <string>hold</string>\n  </array>"));
    }
}
