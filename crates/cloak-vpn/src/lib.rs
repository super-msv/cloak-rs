//! `cloak-vpn`: the whole system's traffic through rotating VPN tunnels,
//! with per-host, per-program and per-user rules, DNS blocking (ads,
//! trackers, GAFAM, …) and a live monitor. Linux, macOS and Windows.

pub mod config;
pub mod control;
pub mod daemon;
pub mod doctor;
mod folders;
pub mod ipc;
pub mod monitor;
pub mod procinfo;
pub mod profiles;
pub mod service;
pub mod system;

use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use clap::{Parser, Subcommand};

use crate::config::Config;
use crate::control::{Request, What, parse_duration};

static CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

/// The configuration file in use.
pub fn config_path() -> PathBuf {
    CONFIG_PATH
        .get()
        .cloned()
        .unwrap_or_else(config::default_path)
}

#[derive(Parser)]
#[command(
    name = "cloak-vpn",
    version,
    about = "Send your whole system's traffic through rotating VPN tunnels",
    long_about = "Send your whole system's traffic through rotating VPN tunnels, \
                  with rules per host, program and user, ad and tracker blocking, \
                  and a live monitor.\n\n\
                  Start it with `sudo cloak-vpn up` (from an Administrator terminal on Windows); \
                  everything else talks to the running daemon.\n\
                  Settings: /etc/cloak/vpn.toml, or %ProgramData%\\cloak\\vpn.toml on Windows \
                  (see `cloak-vpn config-example`).",
    after_help = "Examples:\n  \
        sudo cloak-vpn up                     everything through the VPN, ads blocked\n  \
        sudo cloak-vpn up --default direct    no VPN: just watch and block\n  \
        cloak-vpn set --country ch            exit in Switzerland from now on\n  \
        cloak-vpn pause blocking 10m          a site is broken? unblock for 10 minutes\n  \
        cloak-vpn allow example.com --for 1h  or just for that site\n  \
        cloak-vpn monitor github              watch connections that mention github"
)]
struct Cli {
    /// The configuration file.
    #[arg(long, global = true, env = "CLOAK_VPN_CONFIG", value_name = "FILE")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the VPN (needs root). Runs in the background unless --foreground.
    Up {
        /// Stay in the foreground (for systemd), logging to stderr.
        #[arg(long)]
        foreground: bool,
        /// Override the config's `default` route for this run: a profile,
        /// "direct" (no VPN: watch and block only) or "block".
        #[arg(long, value_name = "ROUTE")]
        default: Option<String>,
        /// More logging.
        #[arg(short, long)]
        verbose: bool,
        /// Read the VPN credentials from this folder (a user's settings
        /// folder) instead of the system's.
        #[arg(long, value_name = "DIR")]
        credentials: Option<PathBuf>,
        /// Let this user control and watch it too, as root can (Linux and
        /// macOS; what the desktop app asks for when it starts the VPN).
        #[arg(long, value_name = "USER")]
        control_user: Option<String>,
        /// Start with the hosts, lists, rules and settings in this file
        /// instead of the ones kept from last time (what the desktop app
        /// passes on when they were changed while the VPN was off).
        #[arg(long, value_name = "FILE")]
        runtime: Option<PathBuf>,
        /// Read the key that opens the encrypted credentials from this file
        /// or pipe (`-`: standard input), as hex: root can't open the
        /// keychain they're kept in, so whoever starts it hands it over.
        #[arg(long, value_name = "FILE", requires = "credentials")]
        key_from: Option<PathBuf>,
    },
    /// Stop the VPN and put the system's network back as it was.
    Down,
    /// Show what the VPN is doing.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Change VPN options while running, e.g. `set --country ch`. Any option
    /// of the cloak tools works (--provider, --strategy, --sticky, …).
    /// Changes last across restarts until `reset`.
    #[command(disable_help_flag = true)]
    Set {
        /// Only change this profile (default: every profile in use).
        #[arg(long)]
        profile: Option<String>,
        /// Where unmatched connections go: a profile, "direct" or "block".
        #[arg(long, value_name = "ROUTE")]
        route: Option<String>,
        #[arg(long, action = clap::ArgAction::HelpLong)]
        help: Option<bool>,
        /// VPN options, as for cloak-tunnel: --country ch, --provider mullvad, …
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "OPTIONS"
        )]
        options: Vec<String>,
    },
    /// Undo `set` changes.
    Reset {
        #[arg(long)]
        profile: Option<String>,
    },
    /// Pause the VPN (connections go out directly) or blocking, for a while
    /// or until `resume`.
    Pause {
        #[arg(value_enum, default_value = "vpn")]
        what: WhatArg,
        /// How long: 30s, 10m, 2h, 1d. Default: until `resume`.
        duration: Option<String>,
    },
    /// End a pause.
    Resume {
        #[arg(value_enum, default_value = "all")]
        what: WhatArg,
    },
    /// Turn blocking on or off, add or remove blocklists, or fetch them again.
    Block {
        #[command(subcommand)]
        action: Option<BlockAction>,
    },
    /// Never block these hosts (with subdomains), or only for a while.
    Allow {
        #[arg(required = true)]
        hosts: Vec<String>,
        /// Only for this long: 30s, 10m, 2h, 1d.
        #[arg(long = "for", value_name = "DURATION")]
        duration: Option<String>,
    },
    /// Always block these hosts (with subdomains).
    Deny {
        #[arg(required = true)]
        hosts: Vec<String>,
    },
    /// Take hosts off your allow and deny lists.
    Unlist {
        #[arg(required = true)]
        hosts: Vec<String>,
    },
    /// Say where a connection would go, and why.
    Explain {
        host: String,
        #[arg(default_value_t = 443)]
        port: u16,
        /// As if made by this program (file name or path).
        #[arg(long)]
        program: Option<String>,
        /// As if made by this user id.
        #[arg(long)]
        uid: Option<u32>,
    },
    /// Watch connections and blocked lookups live. Patterns filter like
    /// grep: words match anywhere, `*` is a wildcard, `!word` excludes.
    Monitor {
        patterns: Vec<String>,
        /// One JSON object per line, for scripts.
        #[arg(long)]
        json: bool,
    },
    /// Start cloak-vpn at boot (a systemd unit, launchd daemon or Windows
    /// service running this program), or stop doing so.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Save your VPN provider's credentials, step by step.
    Setup,
    /// Re-read the configuration file.
    Reload,
    /// List the blocklist presets.
    Blocklists,
    /// Check the configuration file.
    Check,
    /// Print an example configuration.
    ConfigExample,
}

#[derive(Subcommand)]
enum BlockAction {
    /// Turn blocking on.
    On,
    /// Turn blocking off.
    Off,
    /// Add blocklists (presets, URLs or files).
    Add {
        #[arg(required = true, value_delimiter = ',')]
        lists: Vec<String>,
    },
    /// Remove blocklists.
    Remove {
        #[arg(required = true, value_delimiter = ',')]
        lists: Vec<String>,
    },
    /// Download every list again now.
    Refresh,
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Install and start the service (needs root or Administrator).
    Install,
    /// Stop and remove the service.
    Uninstall,
    /// Whether the service is installed.
    Status,
    /// Internal: what the Windows service manager runs.
    #[command(hide = true)]
    Run,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum WhatArg {
    Vpn,
    Blocking,
    All,
}

impl From<WhatArg> for What {
    fn from(w: WhatArg) -> What {
        match w {
            WhatArg::Vpn => What::Vpn,
            WhatArg::Blocking => What::Blocking,
            WhatArg::All => What::All,
        }
    }
}

/// Runs the command line. `reexec` is the arguments that start this same
/// command line again from the current executable (empty for `cloak-vpn`
/// itself, `["vpn"]` inside `cloak`).
pub fn main_from(args: Vec<OsString>, reexec: &[&str]) -> ExitCode {
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => e.exit(),
    };
    if let Some(path) = &cli.config {
        let _ = CONFIG_PATH.set(path.clone());
    }
    // Credentials for the profiles, as for the other tools. Done before any
    // threads start: it sets environment variables.
    let daemon_here = matches!(
        &cli.command,
        Command::Up {
            foreground: true,
            ..
        } | Command::Service {
            action: ServiceAction::Run
        }
    );
    if daemon_here {
        if let Command::Up {
            credentials: Some(dir),
            ..
        } = &cli.command
        {
            // SAFETY: still single-threaded.
            unsafe { std::env::set_var("CLOAK_CONFIG_DIR", dir) };
        }
        if let Command::Up {
            credentials: Some(dir),
            key_from: Some(from),
            ..
        } = &cli.command
        {
            match read_key(from) {
                Ok(k) => cloak_reqwest::vault::set_key(dir, k),
                Err(e) => {
                    eprintln!("cloak-vpn: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        if std::env::var_os("CLOAK_CONFIG_DIR").is_none()
            && let Ok(config) = Config::load(&config_path())
        {
            // SAFETY: still single-threaded.
            unsafe { std::env::set_var("CLOAK_CONFIG_DIR", &config.env_dir) };
        }
        for w in cloak_reqwest::envfile::load_default() {
            eprintln!("cloak-vpn: warning: {w}");
        }
    }
    if let Command::Service {
        action: ServiceAction::Run,
    } = &cli.command
    {
        return match run_as_service() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("cloak-vpn: {e}");
                ExitCode::from(1)
            }
        };
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cloak-vpn: {e}");
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(run(cli.command, reexec)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cloak-vpn: {e}");
            ExitCode::from(1)
        }
    }
}

/// The daemon, started by the Windows service manager: logs to a file in
/// the runtime directory, stops when the service is stopped.
#[cfg(windows)]
fn run_as_service() -> Result<(), String> {
    service::run_service(|| {
        // Before writing anything there (the log, as SYSTEM).
        folders::secure_program_data(&Config::load(&config_path())?)?;
        let dir = runtime_dir();
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(file) = std::fs::File::create(dir.join("log")) {
            let _ = tracing_subscriber::fmt()
                .with_env_filter("cloak_vpn=info,cloak_reqwest=warn")
                .with_writer(std::sync::Mutex::new(file))
                .with_ansi(false)
                .with_target(false)
                .try_init();
        }
        tokio::runtime::Runtime::new()
            .map_err(|e| e.to_string())?
            .block_on(up(None, false, None, None))
    })
}

#[cfg(not(windows))]
fn run_as_service() -> Result<(), String> {
    Err(
        "`service run` is for the Windows service manager; here, use `cloak up --foreground`"
            .into(),
    )
}

/// Where the running daemon's control socket is.
pub fn runtime_dir() -> PathBuf {
    Config::load(&config_path())
        .map(|c| c.network.runtime_dir)
        .unwrap_or_else(|_| config::default_runtime_dir())
}

async fn ask(request: Request) -> Result<(), String> {
    let r = control::request(&runtime_dir(), &request)
        .await
        .map_err(|e| e.to_string())?;
    if r.ok {
        print!("{}", r.text);
        if !r.text.ends_with('\n') && !r.text.is_empty() {
            println!();
        }
        Ok(())
    } else {
        Err(r.text)
    }
}

async fn run(command: Command, reexec: &[&str]) -> Result<(), String> {
    match command {
        Command::Up {
            foreground,
            default,
            verbose,
            credentials,
            control_user,
            runtime,
            key_from,
        } => {
            if foreground {
                up(default, verbose, control_user, runtime).await
            } else {
                // Read here (it may be a pipe), passed on to the daemon.
                let key = key_from.as_deref().map(read_key).transpose()?;
                let extra = Extra {
                    credentials,
                    control_user,
                    runtime,
                    key,
                };
                start_background(default, verbose, &extra, reexec).await
            }
        }
        Command::Down => down().await,
        Command::Status { json } => {
            let r = control::request(&runtime_dir(), &Request::Status)
                .await
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&r.data).unwrap_or_default()
                );
            } else {
                print!("{}", r.text);
            }
            Ok(())
        }
        Command::Set {
            profile,
            route,
            options,
            ..
        } => {
            if options.is_empty() && route.is_none() {
                return Err(
                    "nothing to set: e.g. `cloak-vpn set --country ch` or `--route direct`".into(),
                );
            }
            ask(Request::Set {
                profile,
                args: options,
                route,
            })
            .await
        }
        Command::Reset { profile } => ask(Request::Reset { profile }).await,
        Command::Pause { what, duration } => {
            let seconds = duration.as_deref().map(parse_duration).transpose()?;
            ask(Request::Pause {
                what: what.into(),
                seconds,
            })
            .await
        }
        Command::Resume { what } => ask(Request::Resume { what: what.into() }).await,
        Command::Block { action } => {
            ask(match action {
                None => Request::Status,
                Some(BlockAction::On) => Request::BlockOn,
                Some(BlockAction::Off) => Request::BlockOff,
                Some(BlockAction::Add { lists }) => Request::BlockAdd { lists },
                Some(BlockAction::Remove { lists }) => Request::BlockRemove { lists },
                Some(BlockAction::Refresh) => Request::BlockRefresh,
            })
            .await
        }
        Command::Allow { hosts, duration } => {
            let seconds = duration.as_deref().map(parse_duration).transpose()?;
            ask(Request::Allow { hosts, seconds }).await
        }
        Command::Deny { hosts } => ask(Request::Deny { hosts }).await,
        Command::Unlist { hosts } => ask(Request::Unlist { hosts }).await,
        Command::Explain {
            host,
            port,
            program,
            uid,
        } => {
            ask(Request::Explain {
                host,
                port,
                program,
                uid,
            })
            .await
        }
        Command::Monitor { patterns, json } => monitor::run(&runtime_dir(), patterns, json).await,
        Command::Reload => ask(Request::Reload).await,
        Command::Setup => setup().map(|_| ()),
        Command::Service { action } => {
            let text = match action {
                ServiceAction::Install => {
                    need_root()?;
                    let path = config_path();
                    let _config = Config::load(&path)?;
                    #[cfg(windows)]
                    folders::secure_program_data(&_config)?;
                    if control::is_up(&runtime_dir()).await && !service::installed() {
                        return Err(
                            "cloak-vpn is already running: stop it with `cloak down` first, \
                             and the service will start it"
                                .into(),
                        );
                    }
                    service::install(reexec, &path)?
                }
                ServiceAction::Uninstall => {
                    need_root()?;
                    service::uninstall()?
                }
                ServiceAction::Status => if service::installed() {
                    "cloak-vpn is installed as a service and starts at boot"
                } else {
                    "cloak-vpn isn't installed as a service (`cloak service install`)"
                }
                .into(),
                ServiceAction::Run => unreachable!("handled before the runtime starts"),
            };
            println!("{text}");
            Ok(())
        }
        Command::Blocklists => {
            print!("{}", cloak_policy::blocklist::describe());
            println!("\nOn by default: {}.", config::default_lists().join(", "));
            Ok(())
        }
        Command::Check => {
            let path = config_path();
            let config = Config::load(&path)?;
            for (i, r) in config.rules.iter().enumerate() {
                cloak_policy::Rule::compile(i, r)?;
            }
            cloak_policy::blocklist::resolve(&config.block.lists)?;
            for name in config.used_profiles() {
                if let Some(t) = config.profiles.get(&name) {
                    profiles::parse(&profiles::from_table(t)?)
                        .map_err(|e| format!("profile {name}: {e}"))?;
                }
            }
            println!("{}: OK", path.display());
            Ok(())
        }
        Command::ConfigExample => {
            print!("{}", include_str!("../vpn.example.toml"));
            Ok(())
        }
    }
}

fn need_root() -> Result<(), String> {
    if is_admin() {
        Ok(())
    } else if cfg!(windows) {
        Err("this needs Administrator rights: run it from an Administrator terminal".into())
    } else {
        Err("this needs root: run it with sudo".into())
    }
}

/// Running as root, or elevated on Windows.
#[cfg(unix)]
pub fn is_admin() -> bool {
    // SAFETY: no arguments, no failure.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(windows)]
pub fn is_admin() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = std::ptr::null_mut();
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    // SAFETY: plain calls with valid out-pointers; the token is closed.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0 && {
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            ) != 0;
            CloseHandle(token);
            ok && elevation.TokenIsElevated != 0
        }
    }
}

/// `cloak setup`: asks for VPN credentials and saves them. As root (or
/// Administrator) they go where the system-wide VPN reads them; otherwise
/// to your own settings folder, for the other tools. Returns the folder.
pub fn setup() -> Result<PathBuf, String> {
    let (dir, whom) = if is_admin() {
        let dir = Config::load(&config_path())?.env_dir;
        (dir, "the system-wide VPN (`cloak up`)")
    } else {
        let dir = cloak_reqwest::envfile::config_dir()
            .ok_or("can't tell where your settings go: set CLOAK_CONFIG_DIR")?;
        (dir, "you (cloak curl, run, socks); use sudo for `cloak up`")
    };
    eprintln!("Saving VPN credentials for {whom}, in {}.\n", dir.display());
    let file = cloak_reqwest::setup::run(&mut cloak_reqwest::setup::Prompt::terminal(), &dir)?;
    eprintln!("\nSaved {}.", file.display());
    Ok(dir)
}

/// Detaches the background daemon from this terminal.
fn detach(cmd: &mut std::process::Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
}

/// Resolves when the system asks the daemon to stop.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("signal");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        let mut close = windows::ctrl_close().expect("signal");
        let mut shutdown = windows::ctrl_shutdown().expect("signal");
        let mut logoff = windows::ctrl_logoff().expect("signal");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = close.recv() => {}
            _ = shutdown.recv() => {}
            _ = logoff.recv() => {}
        }
    }
}

/// Options `up` passes on to the daemon it starts.
struct Extra {
    credentials: Option<PathBuf>,
    control_user: Option<String>,
    runtime: Option<PathBuf>,
    key: Option<cloak_reqwest::vault::Key>,
}

/// The vault key for `--key-from`: one line of hex from a file, a pipe, or
/// standard input (`-`).
fn read_key(from: &std::path::Path) -> Result<cloak_reqwest::vault::Key, String> {
    let mut line = cloak_reqwest::vault::Zeroizing::new(String::new());
    let read = if from == std::path::Path::new("-") {
        io::stdin().read_line(&mut line).map(|_| ())
    } else {
        std::fs::read_to_string(from).map(|t| *line = t)
    };
    read.map_err(|e| format!("--key-from {}: {e}", from.display()))?;
    cloak_reqwest::vault::unhex(&line)
        .ok_or_else(|| format!("--key-from {}: not a key", from.display()))
}

async fn start_background(
    default: Option<String>,
    verbose: bool,
    extra: &Extra,
    reexec: &[&str],
) -> Result<(), String> {
    need_root()?;
    let config = Config::load(&config_path())?;
    #[cfg(windows)]
    folders::secure_program_data(&config)?;
    let dir = config.network.runtime_dir.clone();
    if control::request(&dir, &Request::Status).await.is_ok() {
        return Err("already running (`cloak-vpn status`)".into());
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let log_path = dir.join("log");
    let log =
        std::fs::File::create(&log_path).map_err(|e| format!("{}: {e}", log_path.display()))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(reexec)
        .arg("--config")
        .arg(config_path())
        .args(["up", "--foreground"]);
    if let Some(d) = &default {
        cmd.args(["--default", d]);
    }
    if verbose {
        cmd.arg("--verbose");
    }
    if let Some(dir) = &extra.credentials {
        cmd.arg("--credentials").arg(dir);
    }
    if let Some(user) = &extra.control_user {
        cmd.args(["--control-user", user]);
    }
    if let Some(file) = &extra.runtime {
        cmd.arg("--runtime").arg(file);
    }
    if extra.key.is_some() {
        cmd.args(["--key-from", "-"]);
    }
    cmd.stdin(if extra.key.is_some() {
        std::process::Stdio::piped()
    } else {
        std::process::Stdio::null()
    })
    .stdout(log.try_clone().map_err(|e| e.to_string())?)
    .stderr(log);
    detach(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    if let (Some(k), Some(mut stdin)) = (&extra.key, child.stdin.take()) {
        use std::io::Write;
        stdin
            .write_all(cloak_reqwest::vault::key_line(k).as_bytes())
            .map_err(|e| format!("handing over the key: {e}"))?;
    }
    eprint!("starting cloak-vpn…");
    for _ in 0..600 {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            eprintln!();
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            return Err(format!(
                "it stopped ({status}):\n{}",
                log.lines()
                    .rev()
                    .take(15)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n")
            ));
        }
        if let Ok(r) = control::request(&dir, &Request::Status).await {
            eprintln!(" up. Logs: {}", log_path.display());
            print!("{}", r.text);
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!(
        "it didn't come up within a minute; see {}",
        log_path.display()
    ))
}

async fn up(
    default: Option<String>,
    verbose: bool,
    control_user: Option<String>,
    runtime: Option<PathBuf>,
) -> Result<(), String> {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| {
        if verbose {
            "cloak_vpn=debug,cloak_reqwest=debug"
        } else {
            "cloak_vpn=info,cloak_reqwest=warn"
        }
        .into()
    });
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(io::stderr().is_terminal())
        .with_target(false)
        .try_init();

    need_root()?;
    let mut config = Config::load(&config_path())?;
    #[cfg(windows)]
    folders::secure_program_data(&config)?;
    #[cfg(unix)]
    folders::private_dir(&config.block.cache_dir)?;
    if let Some(d) = default {
        config.default = d;
        config.validate().map_err(|e| format!("--default: {e}"))?;
    }
    let dir = config.network.runtime_dir.clone();
    if control::request(&dir, &Request::Status).await.is_ok() {
        return Err("already running".into());
    }
    if let Some(file) = runtime {
        daemon::Runtime::read(&file)?.adopt(&config)?;
    }
    if let Some(state) = system::leftover(&dir) {
        tracing::warn!("cleaning up after a previous run that didn't stop properly");
        for w in system::down(&state, &dir) {
            tracing::debug!("{w}");
        }
    }

    system::check(&config)?;
    // Found while the network is still untouched: how cloak's own sockets
    // get around the VPN route.
    let bypass = system::bypass(&config).map_err(|e| format!("finding the network: {e}"))?;
    // Servers are fetched now too.
    let daemon = daemon::Daemon::new(config, Some(bypass.clone())).await?;
    let config = daemon.config.read().unwrap().clone();

    let tun = cloak_netstack::Tun::create(&config.network.interface)
        .map_err(|e| format!("creating {}: {e}", config.network.interface))?;
    let state = system::up(&config, &tun).map_err(|e| format!("setting up the network: {e}"))?;
    daemon.allow_servers();
    let watcher = tokio::spawn(system::watch(bypass, tun.name().to_string()));

    let result = serve(daemon.clone(), &config, tun, control_user.as_deref()).await;

    tracing::info!("stopping");
    watcher.abort();
    for w in system::down(&state, &dir) {
        tracing::warn!("{w}");
    }
    ipc::remove(&dir);
    result
}

async fn serve(
    daemon: Arc<daemon::Daemon>,
    config: &Config,
    tun: cloak_netstack::Tun,
    control_user: Option<&str>,
) -> Result<(), String> {
    let dir = &config.network.runtime_dir;
    let listener = ipc::Listener::bind(dir, config.control_group.as_deref(), control_user)?;
    tokio::spawn(daemon.clone().serve(listener));
    tokio::spawn(daemon.clone().refresh_blocklists());

    let stop = {
        let daemon = daemon.clone();
        async move {
            tokio::select! {
                _ = stop_signal() => {}
                _ = daemon.shutdown.notified() => {}
                _ = service::stop_requested().notified() => {}
            }
        }
    };
    let net = config.network.gateway();
    tracing::info!("up: traffic goes through {} ({net})", tun.name());
    cloak_netstack::run(
        Arc::new(daemon::Net(daemon)),
        cloak_netstack::Config {
            gateway: net,
            prefix: 24,
            mtu: config.network.mtu,
        },
        tun,
        stop,
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

async fn down() -> Result<(), String> {
    let dir = runtime_dir();
    match control::request(&dir, &Request::Shutdown).await {
        Ok(_) => {
            for _ in 0..150 {
                if !control::is_up(&dir).await {
                    println!("cloak-vpn stopped; the network is back to normal");
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err("it didn't stop within 15 seconds".into())
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(e.to_string()),
        Err(_) => match system::leftover(&dir) {
            Some(state) => {
                need_root()?;
                for w in system::down(&state, &dir) {
                    eprintln!("cloak-vpn: {w}");
                }
                println!(
                    "cleaned up after a cloak-vpn that had stopped; the network is back to normal"
                );
                Ok(())
            }
            None => {
                println!("cloak-vpn isn't running");
                Ok(())
            }
        },
    }
}
