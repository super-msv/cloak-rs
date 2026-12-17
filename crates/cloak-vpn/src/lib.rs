//! `cloak-vpn`: the whole system's traffic through rotating VPN tunnels,
//! with per-host, per-program and per-user rules, DNS blocking (ads,
//! trackers, GAFAM, …) and a live monitor. Linux only.

pub mod config;
pub mod control;
pub mod daemon;
pub mod monitor;
pub mod procinfo;
pub mod profiles;
pub mod system;

use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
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
        .unwrap_or_else(|| config::DEFAULT_PATH.into())
}

#[derive(Parser)]
#[command(
    name = "cloak-vpn",
    version,
    about = "Send your whole system's traffic through rotating VPN tunnels",
    long_about = "Send your whole system's traffic through rotating VPN tunnels, \
                  with rules per host, program and user, ad and tracker blocking, \
                  and a live monitor.\n\n\
                  Start it with `sudo cloak-vpn up`; everything else talks to the running daemon.\n\
                  Settings: /etc/cloak/vpn.toml (see `cloak-vpn config-example`). Linux only.",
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
    if let Command::Up {
        foreground: true, ..
    } = &cli.command
    {
        if let Ok(config) = Config::load(&config_path()) {
            if std::env::var_os("CLOAK_CONFIG_DIR").is_none() {
                // SAFETY: still single-threaded.
                unsafe { std::env::set_var("CLOAK_CONFIG_DIR", &config.env_dir) };
            }
        }
        for w in cloak_reqwest::envfile::load_default() {
            eprintln!("cloak-vpn: warning: {w}");
        }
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

fn runtime_dir() -> PathBuf {
    Config::load(&config_path())
        .map(|c| c.network.runtime_dir)
        .unwrap_or_else(|_| "/run/cloak-vpn".into())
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
        } => {
            if foreground {
                up(default, verbose).await
            } else {
                start_background(default, verbose, reexec).await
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
    // SAFETY: no arguments, no failure.
    if unsafe { libc::geteuid() } != 0 {
        return Err("this needs root: sudo cloak-vpn up".into());
    }
    Ok(())
}

async fn start_background(
    default: Option<String>,
    verbose: bool,
    reexec: &[&str],
) -> Result<(), String> {
    need_root()?;
    let config = Config::load(&config_path())?;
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
    cmd.stdin(std::process::Stdio::null())
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log);
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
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

async fn up(default: Option<String>, verbose: bool) -> Result<(), String> {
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
    if let Some(d) = default {
        config.default = d;
        config.validate().map_err(|e| format!("--default: {e}"))?;
    }
    let dir = config.network.runtime_dir.clone();
    if control::request(&dir, &Request::Status).await.is_ok() {
        return Err("already running".into());
    }
    if let Some(state) = system::leftover(&dir) {
        tracing::warn!("cleaning up after a previous run that didn't stop properly");
        for w in system::down(&state, &dir) {
            tracing::debug!("{w}");
        }
    }

    // Servers are fetched now, while the network is still untouched.
    let mark = config.network.mark;
    let daemon = daemon::Daemon::new(config, Some(mark)).await?;
    let config = daemon.config.read().unwrap().clone();

    let tun = cloak_netstack::tun::open(&config.network.interface)
        .map_err(|e| format!("creating {}: {e}", config.network.interface))?;
    let state = system::up(&config).map_err(|e| format!("setting up the network: {e}"))?;

    let result = serve(daemon.clone(), &config, tun).await;

    tracing::info!("stopping");
    for w in system::down(&state, &dir) {
        tracing::warn!("{w}");
    }
    let _ = std::fs::remove_file(dir.join(control::SOCKET));
    result
}

async fn serve(
    daemon: Arc<daemon::Daemon>,
    config: &Config,
    tun: std::os::fd::OwnedFd,
) -> Result<(), String> {
    let dir = &config.network.runtime_dir;
    let sock = dir.join(control::SOCKET);
    let _ = std::fs::remove_file(&sock);
    let listener =
        tokio::net::UnixListener::bind(&sock).map_err(|e| format!("{}: {e}", sock.display()))?;
    restrict(&sock, config.control_group.as_deref())?;
    tokio::spawn(daemon.clone().serve(listener));
    tokio::spawn(daemon.clone().refresh_blocklists());

    let stop = {
        let daemon = daemon.clone();
        async move {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("signal");
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
                _ = daemon.shutdown.notified() => {}
            }
        }
    };
    let net = config.network.gateway();
    tracing::info!(
        "up: traffic goes through {} ({net})",
        config.network.interface
    );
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

/// Only root, or root and `group`, may use the control socket.
fn restrict(path: &Path, group: Option<&str>) -> Result<(), String> {
    let mode = if group.is_some() { 0o660 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| e.to_string())?;
    if let Some(group) = group {
        let c = std::ffi::CString::new(group).map_err(|_| "bad control_group".to_string())?;
        // SAFETY: getgrnam with a valid C string; read at once.
        let gr = unsafe { libc::getgrnam(c.as_ptr()) };
        if gr.is_null() {
            return Err(format!("control_group: no group named `{group}`"));
        }
        let gid = unsafe { (*gr).gr_gid };
        std::os::unix::fs::chown(path, Some(0), Some(gid)).map_err(|e| e.to_string())?;
        // The directory must be reachable too.
        if let Some(parent) = path.parent() {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
        }
    }
    Ok(())
}

async fn down() -> Result<(), String> {
    let dir = runtime_dir();
    match control::request(&dir, &Request::Shutdown).await {
        Ok(_) => {
            for _ in 0..150 {
                if !dir.join(control::SOCKET).exists() {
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
