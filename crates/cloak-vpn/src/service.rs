//! Starting cloak-vpn at boot: a systemd unit (Linux), a launchd daemon
//! (macOS) or a Windows service, all running `up` in the foreground from
//! this same program.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use tokio::sync::Notify;

pub const NAME: &str = "cloak-vpn";

/// Set when the service manager asks the daemon to stop (Windows).
pub fn stop_requested() -> &'static Notify {
    static STOP: OnceLock<Notify> = OnceLock::new();
    STOP.get_or_init(Notify::new)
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

#[cfg(target_os = "linux")]
mod imp {
    use super::*;

    const UNIT: &str = "/etc/systemd/system/cloak-vpn.service";

    /// Quotes for a systemd command line.
    fn quote(arg: &str) -> String {
        if arg.contains(|c: char| c.is_whitespace() || c == '"' || c == '\\') {
            format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            arg.to_string()
        }
    }

    pub fn install(reexec: &[&str], config: &Path) -> Result<String, String> {
        let config = absolute(config);
        let line = |tail: &[&str]| -> Result<String, String> {
            Ok(command_line(reexec, &config, tail)?
                .iter()
                .map(|a| quote(a))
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
        run("systemctl", &["daemon-reload"])?;
        run("systemctl", &["enable", "--now", "cloak-vpn.service"])?;
        Ok(format!(
            "installed {UNIT}: cloak-vpn is running and starts at boot"
        ))
    }

    pub fn uninstall() -> Result<String, String> {
        if !Path::new(UNIT).exists() {
            return Ok("cloak-vpn isn't installed as a service".into());
        }
        let _ = run("systemctl", &["disable", "--now", "cloak-vpn.service"]);
        std::fs::remove_file(UNIT).map_err(|e| format!("{UNIT}: {e}"))?;
        run("systemctl", &["daemon-reload"])?;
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
    const LOG: &str = "/var/log/cloak-vpn.log";

    fn xml(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    pub fn install(reexec: &[&str], config: &Path) -> Result<String, String> {
        let args = command_line(reexec, &absolute(config), &["up", "--foreground"])?;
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
        let _ = run("launchctl", &["bootout", &format!("system/{NAME}")]);
        std::fs::write(PLIST, plist).map_err(|e| format!("{PLIST}: {e}"))?;
        run("launchctl", &["bootstrap", "system", PLIST])?;
        Ok(format!(
            "installed {PLIST}: cloak-vpn is running and starts at boot (logs in {LOG})"
        ))
    }

    pub fn uninstall() -> Result<String, String> {
        if !Path::new(PLIST).exists() {
            return Ok("cloak-vpn isn't installed as a service".into());
        }
        let _ = run("launchctl", &["bootout", &format!("system/{NAME}")]);
        std::fs::remove_file(PLIST).map_err(|e| format!("{PLIST}: {e}"))?;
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
        if service
            .query_status()
            .is_ok_and(|s| s.current_state != ServiceState::Stopped)
        {
            let _ = service.stop();
        }
        service
            .delete()
            .map_err(|e| format!("removing the service: {e}"))?;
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
