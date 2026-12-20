#![doc = include_str!("../README.md")]
//!
//! # The library
//!
//! This crate is mainly a program. Its library is what the `cloak`
//! command and the desktop app build on: [`main_from`] runs the command
//! line, and [`config`] is the `vpn.toml` format. The other modules are
//! shared with those programs and hidden here; they change with them.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod apps;
pub mod config;
#[doc(hidden)]
pub mod control;
#[doc(hidden)]
pub mod daemon;
#[doc(hidden)]
pub mod doctor;
mod folders;
#[doc(hidden)]
pub mod ipc;
#[doc(hidden)]
pub mod leaks;
#[doc(hidden)]
pub mod monitor;
pub mod notice;
#[doc(hidden)]
pub mod procinfo;
pub mod profiles;
pub mod rescue;
#[doc(hidden)]
pub mod service;
#[doc(hidden)]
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
pub use crate::notice::{Notice, kill_switch_notice, print_notice};

/// `help kill-switch` (or `help offline`) among `args` (after the program
/// name): everything about getting unstuck, offline.
pub fn kill_switch_help(args: &[OsString]) -> Option<String> {
    match args {
        [help, topic] if help == "help" && (topic == "kill-switch" || topic == "offline") => {
            Some(rescue::help_text(rescue::Os::this()))
        }
        _ => None,
    }
}

/// The daemon itself, and the boot-time block (`up --foreground`, `service
/// run`, `service hold`): no notice, they're what fixes it.
pub fn is_service_run(args: &[OsString]) -> bool {
    let has = |w: &str| args.iter().any(|a| a == w);
    (has("up") && has("--foreground")) || (has("service") && (has("run") || has("hold")))
}

/// Commands where the notice also says the kill switch is on when all is
/// well: the bare command, help, `status`.
pub fn shows_healthy_notice(args: &[OsString]) -> bool {
    let mut words = args.iter().filter_map(|a| a.to_str());
    let first = loop {
        match words.next() {
            Some("--config") => {
                words.next();
            }
            Some(a) if a.starts_with("--config=") => {}
            other => break other,
        }
    };
    first.is_none_or(|a| matches!(a, "help" | "-h" | "--help" | "status"))
}

static CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

/// The configuration file in use: `--config`, else `CLOAK_VPN_CONFIG`
/// (so `cloak doctor` reads the same one), else the usual place.
pub fn config_path() -> PathBuf {
    CONFIG_PATH
        .get()
        .cloned()
        .or_else(|| std::env::var_os("CLOAK_VPN_CONFIG").map(PathBuf::from))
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
        cloak-vpn app firefox --profile ch    one app through its own VPN profile\n  \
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
        /// Read the key that opens the encrypted VPN credentials (and
        /// nothing else in the folder) from this file or pipe (`-`:
        /// standard input), as hex: root can't open the keychain the
        /// folder's key is kept in, so whoever starts it hands this over.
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
    /// Change VPN options while running, e.g. `set --country ch`. Options
    /// that choose servers work (--country, --provider, --entry,
    /// --obfuscate, --strategy, --sticky, a provider's --…-country,
    /// …); credentials and keys don't (put those in /etc/cloak). Changes
    /// last across restarts until `reset`.
    #[command(disable_help_flag = true)]
    Set {
        /// Only change this profile (default: every profile in use).
        #[arg(long)]
        profile: Option<String>,
        /// Where unmatched connections go: a profile, "direct" or "block".
        #[arg(long, value_name = "ROUTE")]
        route: Option<String>,
        #[arg(short = 'h', long, action = clap::ArgAction::HelpLong)]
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
    /// Route one app: through a VPN profile, directly (around the VPN, an
    /// explicit opt-in) or blocked. `app list` shows your apps, `app
    /// running` the apps running now.
    #[command(after_help = "Examples:\n  \
        cloak-vpn app firefox --profile ch          Firefox exits in Switzerland\n  \
        cloak-vpn app flatpak:com.spotify.Client --block\n  \
        cloak-vpn app /opt/game/game --direct       around the VPN, from your own address\n  \
        cloak-vpn app firefox --remove              back to the rules and the default\n  \
        cloak-vpn app list                          your apps and where they go\n  \
        cloak-vpn app running                       apps running now, to pick from\n\n\
        An app is recognised by its executable's path and its SHA-256, so a renamed or \
        copied binary is still blocked; flatpak and snap apps by their id (Linux), .app \
        bundles by their bundle id (macOS). A direct app goes direct only while its \
        binary is the one you opted in; once it changes (an update), it goes through \
        the VPN until you add it again.")]
    App {
        /// A name (`firefox`), a path, `flatpak:ID`, `snap:NAME`,
        /// `bundle:ID` or an `.app`; or `list`, `running`.
        app: String,
        /// Through this VPN profile.
        #[arg(long, value_name = "NAME", group = "route")]
        profile: Option<String>,
        /// Through the VPN (the default profile).
        #[arg(long, group = "route")]
        vpn: bool,
        /// Directly, from your own address, around the VPN.
        #[arg(long, group = "route")]
        direct: bool,
        /// Blocked: nothing it sends gets out.
        #[arg(long, group = "route")]
        block: bool,
        /// Take it off the list: rules and the default route decide again.
        #[arg(long, group = "route")]
        remove: bool,
        /// Print JSON (with `list` and `running`).
        #[arg(long)]
        json: bool,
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
    /// Internal: the boot-time block, run before the network starts. Puts
    /// the kill switch up on its own (if it's on in the configuration)
    /// until cloak-vpn is up; `cloak down` lifts it.
    #[command(hide = true)]
    Hold,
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
    if let Some(text) = kill_switch_help(args.get(1..).unwrap_or_default()) {
        print!("{text}");
        return ExitCode::SUCCESS;
    }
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
                Ok(k) => cloak_reqwest::vault::set_vpn_key(dir, k),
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
            let dir = runtime_dir();
            let r = match control::request(&dir, &Request::Status).await {
                Ok(r) => r,
                Err(e) => {
                    // Also for those who can't read its record, or use a
                    // socket left by a crash.
                    let held = (system::leftover(&dir).is_some()
                        && e.kind() != io::ErrorKind::PermissionDenied)
                        || notice::detect(&dir).await == Some(Notice::Held);
                    return Err(if held {
                        format!(
                            "cloak-vpn isn't running, but its kill switch is on: nothing gets out \
                             around the VPN (the local network still works). Start it with `{}` \
                             (its log says what stopped it), or lift the kill switch with `{}` \
                             (traffic then goes out directly). `cloak help kill-switch` has more.",
                            rescue::Os::this().admin("up"),
                            rescue::Os::this().admin("down"),
                        )
                    } else {
                        e.to_string()
                    });
                }
            };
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
        Command::App {
            app,
            profile,
            vpn,
            direct,
            block,
            remove,
            json,
        } => {
            let route = if direct {
                Some(cloak_policy::rules::DIRECT.to_string())
            } else if block {
                Some(cloak_policy::rules::BLOCK.to_string())
            } else if vpn {
                Some(config::DEFAULT_PROFILE.to_string())
            } else {
                profile
            };
            app_command(&app, route, remove, json).await
        }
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
                    let text = service::install(reexec, &path)?;
                    match rescue::write_files() {
                        Ok(file) => format!(
                            "{text}\nIf the kill switch ever blocks the internet: \
                             `cloak help kill-switch`, also in {}",
                            file.display()
                        ),
                        Err(e) => format!("{text}\nwarning: {e}"),
                    }
                }
                ServiceAction::Uninstall => {
                    need_root()?;
                    let text = service::uninstall()?;
                    // A kill switch held at boot, or by a run that stopped
                    // badly, goes with the service.
                    let dir = runtime_dir();
                    if !control::is_up(&dir).await
                        && let Some(state) = system::leftover(&dir)
                    {
                        for w in system::down(&state, &dir) {
                            eprintln!("cloak-vpn: {w}");
                        }
                    }
                    text
                }
                ServiceAction::Status => if service::installed() {
                    "cloak-vpn is installed as a service and starts at boot"
                } else {
                    "cloak-vpn isn't installed as a service (`cloak service install`)"
                }
                .into(),
                ServiceAction::Run => unreachable!("handled before the runtime starts"),
                ServiceAction::Hold => {
                    need_root()?;
                    hold_at_boot().await?
                }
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

/// `cloak-vpn app`: through the running daemon, or, while it's off, in
/// the changes it starts with (as root).
async fn app_command(
    app: &str,
    route: Option<String>,
    remove: bool,
    json: bool,
) -> Result<(), String> {
    use cloak_reqwest::style::{self, Colors};
    let colors = Colors::for_terminal(io::stdout().is_terminal());
    let config = Config::load(&config_path())?;
    let dir = config.network.runtime_dir.clone();
    let up = control::is_up(&dir).await;
    let list = || async {
        if up {
            control::request(&dir, &Request::Apps)
                .await
                .map(|r| r.data)
                .map_err(|e| e.to_string())
        } else {
            Ok(daemon::app_list(&config, &daemon::Runtime::load(&config)))
        }
    };
    let paint = |route: &str, text: &str| match route {
        cloak_policy::rules::DIRECT => style::tint(text, style::WARNING, colors),
        cloak_policy::rules::BLOCK => style::tint(text, style::BLOCK, colors),
        _ => text.to_string(),
    };
    match (app, &route, remove) {
        ("list", None, false) => {
            let list = list().await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list).unwrap_or_default()
                );
                return Ok(());
            }
            let text = daemon::apps_text(&list);
            let routes: Vec<&str> = list
                .as_array()
                .into_iter()
                .flatten()
                .map(|a| a["route"].as_str().unwrap_or(""))
                .collect();
            for (i, line) in text.lines().enumerate() {
                println!("{}", paint(routes.get(i).copied().unwrap_or(""), line));
            }
            if !up {
                println!(
                    "{}",
                    style::dim(
                        "(cloak-vpn isn't running: these apply when it starts)",
                        colors
                    )
                );
            }
            Ok(())
        }
        ("running", None, false) => {
            let running = apps::running();
            let mine = list().await.unwrap_or_default();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&running).unwrap_or_default()
                );
                return Ok(());
            }
            let mut out = io::stdout().lock();
            for r in &running {
                let route = mine.as_array().into_iter().flatten().find(|a| {
                    a["path"].as_str() == Some(r.path.as_str())
                        || (r.id.is_some() && a["id"].as_str() == r.id.as_deref())
                });
                let route = route.and_then(|a| a["route"].as_str()).unwrap_or("");
                let tag = match route {
                    "" => String::new(),
                    r => format!(" → {}", paint(r, r)),
                };
                let line = format!(
                    "{:<20} {}{}",
                    r.name,
                    style::dim(r.id.as_deref().unwrap_or(&r.path), colors),
                    tag
                );
                use std::io::Write;
                if writeln!(out, "{line}").is_err() {
                    break; // e.g. `| head`
                }
            }
            Ok(())
        }
        (_, None, false) => {
            let list = list().await?;
            let found = list
                .as_array()
                .into_iter()
                .flatten()
                .find(|a| a["name"].as_str() == Some(app) || a["id"].as_str() == Some(app));
            match found {
                Some(a) => {
                    let route = a["route"].as_str().unwrap_or("");
                    println!("{} {}", app, paint(route, &apps::route_words(route)));
                    Ok(())
                }
                None => {
                    println!(
                        "{app} has no route of its own: rules and the default decide \
                         (`cloak explain HOST --program PATH` says where a connection goes)"
                    );
                    Ok(())
                }
            }
        }
        _ => {
            let request = if remove {
                Request::AppRemove {
                    name: app.to_string(),
                }
            } else {
                let route = route.expect("a route");
                Request::App {
                    app: apps::resolve(app, &route)?,
                }
            };
            let text = if up {
                let r = control::request(&dir, &request)
                    .await
                    .map_err(|e| e.to_string())?;
                if !r.ok {
                    return Err(r.text);
                }
                r.text
            } else {
                if !is_admin() {
                    return Err(format!(
                        "cloak-vpn isn't running: start it (`{}`), or run this as \
                         {} to keep it for when it starts",
                        rescue::Os::this().admin("up"),
                        if cfg!(windows) {
                            "Administrator"
                        } else {
                            "root"
                        }
                    ));
                }
                let mut runtime = daemon::Runtime::load(&config);
                let text = runtime.change(&config, request.clone())?;
                runtime.adopt(&config)?;
                format!("{text} (when cloak-vpn starts)")
            };
            let first = text.lines().next().unwrap_or_default();
            let route = match &request {
                Request::App { app } => app.route.as_str(),
                _ => "",
            };
            println!("{}", paint(route, first));
            for line in text.lines().skip(1) {
                println!("{line}");
            }
            if route == cloak_policy::rules::DIRECT {
                println!(
                    "{}",
                    style::tint(
                        &format!(
                            "Websites it talks to see your real address. Undo: `cloak vpn app \
                             {app} --vpn` or `--remove`."
                        ),
                        style::WARNING,
                        colors
                    )
                );
            }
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

/// Running as root, or elevated on Windows.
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
    // It names the sites you visit: root's, and control_group's to read.
    #[cfg(unix)]
    let log = folders::private_file(&log_path, config.control_group.as_deref())?;
    #[cfg(not(unix))]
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

/// `service hold`: the boot-time block. Puts the kill switch up on its own
/// if the configuration has it on and cloak isn't already up (or holding).
async fn hold_at_boot() -> Result<String, String> {
    let mut config = Config::load(&config_path())?;
    daemon::Runtime::load(&config).advanced.apply(&mut config);
    if !config.kill_switch {
        return Ok("the kill switch is off in the configuration: nothing to hold".into());
    }
    let dir = config.network.runtime_dir.clone();
    if control::is_up(&dir).await || system::leftover(&dir).is_some() {
        return Ok("cloak-vpn is already up or holding its kill switch".into());
    }
    let _ = rescue::write_files();
    system::hold_kill_switch(&config).map_err(|e| format!("holding the kill switch: {e}"))?;
    Ok(
        "kill switch on until cloak-vpn is up: nothing gets out around the VPN (the local \
         network still works); `cloak down` lifts it"
            .into(),
    )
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
    daemon::Runtime::load(&config).advanced.apply(&mut config);
    // How to get unstuck, on disk, before the kill switch can block.
    if config.kill_switch
        && let Err(e) = rescue::write_files()
    {
        tracing::warn!("the kill switch's help file: {e}");
    }
    // A kill switch left on (by the boot-time block, or a previous run that
    // didn't stop properly) stays on while cloak starts: cloak's own
    // requests (server lists, logins) get through it, nothing else does.
    let held = config.kill_switch && system::leftover(&dir).is_some();
    if let Some(state) = system::leftover(&dir) {
        if held {
            tracing::info!("the kill switch is on: it stays on while cloak starts");
            for w in system::down_keeping_kill_switch(&state, &dir) {
                tracing::debug!("{w}");
            }
            system::hold_kill_switch(&config)
                .map_err(|e| format!("keeping the kill switch on: {e}"))?;
        } else {
            tracing::warn!("cleaning up after a previous run that didn't stop properly");
            for w in system::down(&state, &dir) {
                tracing::debug!("{w}");
            }
        }
    }

    let started = async {
        system::check(&config)?;
        // Found while the network is still untouched: how cloak's own sockets
        // get around the VPN route.
        let bypass = system::bypass(&config).map_err(|e| format!("finding the network: {e}"))?;
        // Servers are fetched now too.
        let daemon = daemon::Daemon::new(config, Some(bypass.clone())).await?;
        let config = daemon.config.read().unwrap().clone();

        let tun = cloak_netstack::Tun::create(&config.network.interface)
            .map_err(|e| format!("creating {}: {e}", config.network.interface))?;
        let state =
            system::up(&config, &tun, held).map_err(|e| format!("setting up the network: {e}"))?;
        Ok::<_, String>((bypass, daemon, config, tun, state))
    }
    .await;
    let (bypass, daemon, config, tun, state) = match started {
        Ok(s) => s,
        Err(e) if held => return Err(kept_on(e)),
        Err(e) => return Err(e),
    };
    daemon.allow_servers();
    let watcher = tokio::spawn(system::watch(bypass, tun.name().to_string()));

    let result = serve(daemon.clone(), &config, tun, control_user.as_deref()).await;

    tracing::info!("stopping");
    watcher.abort();
    // Turned off on purpose (`cloak down`, a signal, the service stopped):
    // the network goes back to normal. Stopped by an error, or because the
    // computer is shutting down: the kill switch stays.
    let keep = config.kill_switch && (result.is_err() || service::system_shutting_down());
    if keep {
        for w in system::down_keeping_kill_switch(&state, &dir) {
            tracing::warn!("{w}");
        }
        match system::hold_kill_switch(&config) {
            Ok(()) => tracing::info!(
                "the kill switch stays on until cloak-vpn is up again; `cloak down` lifts it"
            ),
            Err(e) => tracing::warn!("keeping the kill switch on: {e}"),
        }
    } else {
        for w in system::down(&state, &dir) {
            tracing::warn!("{w}");
        }
    }
    ipc::remove(&dir);
    result
}

/// After `error` starting with the kill switch held: it stays, and says so.
fn kept_on(error: String) -> String {
    format!(
        "{error}\nThe kill switch stays on, so nothing gets out around the VPN (the local \
         network still works). Fix the problem and start cloak again (`cloak up`), or lift \
         the kill switch with `cloak down`."
    )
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

/// What `down` leaves: said plainly, as it's a change of route.
const DIRECT_NOW: &str = "your traffic now goes out directly, outside the VPN, as it did before \
                          cloak (`cloak up` to start it again)";

async fn down() -> Result<(), String> {
    let dir = runtime_dir();
    match control::request(&dir, &Request::Shutdown).await {
        Ok(_) => {
            for _ in 0..150 {
                if !control::is_up(&dir).await {
                    println!("cloak-vpn stopped and the kill switch is off: {DIRECT_NOW}");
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
                if system::leftover(&dir).is_some() {
                    return Err(
                        "the kill switch or cloak's DNS couldn't be lifted (see above): run \
                         `cloak down` again, or see `cloak help kill-switch`"
                            .into(),
                    );
                }
                println!(
                    "the kill switch is off (cloak-vpn wasn't running; its changes are undone): \
                     {DIRECT_NOW}"
                );
                Ok(())
            }
            // There, but only root may read it.
            None if notice::detect(&dir).await.is_some() => Err(need_root()
                .err()
                .unwrap_or_else(|| "can't read cloak-vpn's record of the kill switch".into())),
            None => {
                println!("cloak-vpn isn't running");
                Ok(())
            }
        },
    }
}
