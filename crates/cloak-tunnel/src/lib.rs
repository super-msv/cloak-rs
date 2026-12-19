#![doc = include_str!("../README.md")]
//!
//! # The library
//!
//! This crate is mainly a program. Its library is [`main_from`], which the
//! `cloak` program runs for `cloak run`, `socks` and `connect`.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

#[cfg(target_os = "linux")]
mod netns;

use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use bytes::Bytes;
use clap::{Parser, Subcommand};
use cloak_policy::Filter;
use cloak_policy::cli::BlockArgs;
use cloak_reqwest::cli::{TorArgs, VpnArgs};
use cloak_reqwest::{Connector, SocksAuth};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Parser)]
#[command(
    name = "cloak-tunnel",
    version,
    about = "Send any program's traffic through rotating VPN tunnels",
    after_help = "VPN settings come from the options of each subcommand or their \
                  environment variables; see `cloak-tunnel <command> --help`."
)]
struct Cli {
    /// Log which VPN endpoint each connection uses (to stderr).
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a program with all of its network traffic going through the VPN.
    ///
    /// The program gets its own network namespace: every TCP connection it
    /// makes goes out through the VPN pool, DNS is resolved inside the VPN,
    /// and if cloak-tunnel stops the program has no network at all. Other UDP
    /// (QUIC, WebRTC) and ICMP (ping) are not supported. Linux only; needs
    /// unprivileged user namespaces, but not root.
    ///
    /// Example: cloak-tunnel run -- git push
    Run {
        #[command(flatten)]
        vpn: VpnArgs,

        #[command(flatten)]
        tor: TorArgs,

        #[command(flatten)]
        block: BlockArgs,

        /// Connect to these hosts directly instead of through the VPN (with
        /// their subdomains; `*` wildcards work). They see your real address.
        #[arg(
            long,
            value_delimiter = ',',
            env = "CLOAK_DIRECT_HOST",
            help_heading = "Routing"
        )]
        direct_host: Vec<String>,

        /// Let the program use this Unix socket (or folder of them) after
        /// all. The ones that could reach the network around the VPN are
        /// hidden from it: D-Bus (the system's DNS, opening links in your
        /// browser), systemd's user manager, Docker, Podman, containerd,
        /// snapd and GnuPG's dirmngr. Your display and sound stay. Repeatable.
        #[arg(long, value_name = "PATH", help_heading = "Routing")]
        allow_socket: Vec<PathBuf>,

        /// The program and its arguments (put them after `--`).
        #[arg(
            required_unless_present_any = ["list_endpoints", "list_blocklists"],
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        command: Vec<OsString>,
    },

    /// Run a SOCKS5 proxy that sends each connection through the VPN.
    ///
    /// Point programs at it as a "SOCKS5" proxy with remote DNS (e.g.
    /// socks5h://127.0.0.1:1080), so host names are resolved inside the VPN.
    Socks {
        #[command(flatten)]
        vpn: VpnArgs,

        #[command(flatten)]
        tor: TorArgs,

        /// Address to listen on. Anything that can reach it can use your VPN,
        /// so keep it on 127.0.0.1 unless you add --auth.
        #[arg(long, env = "CLOAK_SOCKS_LISTEN", default_value = "127.0.0.1:1080")]
        listen: SocketAddr,

        /// Require this "user:password" from clients.
        #[arg(long, env = "CLOAK_SOCKS_AUTH", hide_env_values = true)]
        auth: Option<String>,
    },

    /// Open one connection through the VPN and relay it on stdin/stdout.
    ///
    /// For SSH (and so `git` over SSH):
    ///   ProxyCommand cloak-tunnel connect %h %p
    Connect {
        #[command(flatten)]
        vpn: VpnArgs,

        #[command(flatten)]
        tor: TorArgs,

        #[arg(required_unless_present = "list_endpoints")]
        host: Option<String>,

        #[arg(required_unless_present = "list_endpoints")]
        port: Option<u16>,
    },

    /// Internal: sets up the namespace, then becomes the program.
    #[command(name = "__child", hide = true)]
    Child {
        #[arg(long)]
        fd: i32,
        #[arg(long)]
        resolv: PathBuf,
        #[arg(long)]
        allow_socket: Vec<PathBuf>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
}

/// Arguments that start this command line again from the current
/// executable (`["tunnel"]` inside `cloak`).
static REEXEC: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn reexec_args() -> &'static [String] {
    REEXEC.get().map(Vec::as_slice).unwrap_or(&[])
}

/// Runs the command line (`args` includes the program name). `reexec`: the
/// arguments that reach this command line from the current executable.
pub fn main_from(args: Vec<OsString>, reexec: &[&str]) -> ExitCode {
    let _ = REEXEC.set(reexec.iter().map(|s| s.to_string()).collect());
    // Settings from ~/.config/cloak/*.env, under real environment variables.
    // Done before anything else: it sets environment variables.
    // Not the namespace's child, which runs your program: it needs none of
    // them, and the program mustn't get your credentials.
    let child = args.get(1).is_some_and(|a| a == "__child");
    let warnings = if child {
        Vec::new()
    } else {
        cloak_reqwest::envfile::load_default()
    };
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };

    // The helper must stay single-threaded: no runtime, no logging setup.
    if let Command::Child {
        fd,
        resolv,
        allow_socket,
        command,
    } = &cli.command
    {
        #[cfg(target_os = "linux")]
        let error = netns::child(*fd, resolv, allow_socket, command);
        #[cfg(not(target_os = "linux"))]
        let error = {
            let _ = (fd, resolv, allow_socket, command);
            io::Error::other("namespaces are Linux only")
        };
        eprintln!("cloak-tunnel: {error}");
        return ExitCode::from(if error.kind() == io::ErrorKind::NotFound {
            127
        } else {
            126
        });
    }

    for warning in warnings {
        eprintln!("cloak: warning: {warning}");
    }

    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| {
        if cli.verbose {
            "cloak_reqwest=debug,cloak_tunnel=debug"
        } else {
            "warn"
        }
        .into()
    });
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(io::stderr().is_terminal())
        .without_time()
        .with_target(false)
        .init();

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cloak-tunnel: {e}");
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(run(cli.command)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("cloak-tunnel: {e}");
            ExitCode::from(1)
        }
    }
}

async fn connector(vpn: &VpnArgs, tor: &TorArgs) -> Result<Option<Connector>, String> {
    let connector = tor
        .builder(vpn)?
        .build_connector()
        .await
        .map_err(|e| e.to_string())?;
    if vpn.list_endpoints {
        // A fifth column marks routes with a post-quantum key exchange.
        let pq = if connector.is_quantum_resistant() {
            "\tpost-quantum"
        } else {
            ""
        };
        for e in connector.endpoints() {
            println!(
                "{}\t{}\t{}\t{}{pq}",
                e.provider,
                e.country.as_deref().unwrap_or("-"),
                e.name,
                e.wireguard.remote_label()
            );
        }
        if let Some(bridges) = connector.tor_bridges() {
            println!("tor\t-\tbridges\t{bridges}");
        }
        return Ok(None);
    }
    Ok(Some(connector))
}

async fn run(command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Run {
            vpn,
            tor,
            block,
            direct_host,
            allow_socket,
            command,
        } => {
            if block.list_blocklists {
                print!("{}", cloak_policy::blocklist::describe());
                return Ok(ExitCode::SUCCESS);
            }
            let Some(connector) = connector(&vpn, &tor).await? else {
                return Ok(ExitCode::SUCCESS);
            };
            let filter = if block.enabled() {
                Some(load_filter(&connector, &block).await?)
            } else {
                None
            };
            let policy = Policy {
                connector,
                filter,
                direct: direct_host
                    .iter()
                    .map(|p| cloak_policy::rules::normalize_pattern(p))
                    .collect(),
            };
            run_program(policy, &command, &allow_socket).await
        }
        Command::Socks {
            vpn,
            tor,
            listen,
            auth,
        } => {
            let Some(connector) = connector(&vpn, &tor).await? else {
                return Ok(ExitCode::SUCCESS);
            };
            let auth = auth
                .map(|a| {
                    let (username, password) = a
                        .split_once(':')
                        .ok_or("--auth must look like user:password")?;
                    Ok::<_, String>(SocksAuth {
                        username: username.into(),
                        password: password.into(),
                    })
                })
                .transpose()?;
            let server = connector
                .serve_socks(listen, auth)
                .await
                .map_err(|e| format!("listening on {listen}: {e}"))?;
            // Machine-readable first line (the port may have been 0).
            println!("listening on {}", server.addr());
            let bridges = connector
                .tor_bridges()
                .map(|b| format!(", entered through {b}"))
                .unwrap_or_default();
            let route = match (connector.is_tor(), connector.endpoints().len()) {
                (false, n) => format!("{n} VPN endpoints"),
                (true, 0) => format!("over Tor{bridges}"),
                (true, n) => format!("over Tor, reached through {n} VPN endpoints{bridges}"),
            };
            eprintln!(
                "SOCKS5 proxy ready: use socks5h://{} ({route}). Ctrl-C to stop.",
                server.addr(),
            );
            tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Connect {
            vpn,
            tor,
            host,
            port,
        } => {
            let Some(connector) = connector(&vpn, &tor).await? else {
                return Ok(ExitCode::SUCCESS);
            };
            let (host, port) = (host.unwrap_or_default(), port.unwrap_or_default());
            let stream = connector
                .connect(&host, port)
                .await
                .map_err(|e| format!("{host}:{port}: {e}"))?;
            relay_stdio(stream).await.map_err(|e| e.to_string())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Child { .. } => unreachable!("handled before the runtime starts"),
    }
}

/// Downloads (through the VPN) or reads from the cache the blocklists asked for.
async fn load_filter(connector: &Connector, block: &BlockArgs) -> Result<Filter, String> {
    let lists = cloak_policy::blocklist::resolve(&block.block)?;
    let client = connector.client().await.map_err(|e| e.to_string())?;
    let loaded =
        cloak_policy::blocklist::load(&lists, &cloak_policy::Cache::user_default(), Some(&client))
            .await;
    for warning in &loaded.warnings {
        eprintln!("cloak-tunnel: warning: {warning}");
    }
    tracing::info!(
        "blocking {} domains from {} lists",
        loaded.blocklist.len(),
        lists.len()
    );
    Ok(Filter::new(
        std::sync::Arc::new(loaded.blocklist),
        &block.allow_host,
        &block.block_host,
    ))
}

#[cfg(not(target_os = "linux"))]
async fn run_program(
    policy: Policy,
    command: &[OsString],
    allow_socket: &[PathBuf],
) -> Result<ExitCode, String> {
    let _ = (policy, command, allow_socket);
    Err(
        "`run` needs Linux network namespaces. On macOS and Windows, use `cloak up` \
         (the whole system, with rules per program) or `cloak socks`"
            .into(),
    )
}

#[cfg(target_os = "linux")]
async fn run_program(
    policy: Policy,
    command: &[OsString],
    allow_socket: &[PathBuf],
) -> Result<ExitCode, String> {
    let started = std::time::Instant::now();
    let (mut child, tun, _resolv) =
        netns::spawn(command, allow_socket).map_err(|e| e.to_string())?;
    let (exited_tx, exited_rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = exited_tx.send(child.wait());
    });

    // Ctrl-C goes to the program (it's in our process group); we keep the
    // tunnel up until it has actually exited.
    tokio::spawn(async {
        loop {
            let _ = tokio::signal::ctrl_c().await;
        }
    });

    let (status_tx, status_rx) = tokio::sync::oneshot::channel();
    let stop = async move {
        let status = exited_rx.await;
        let _ = status_tx.send(status);
    };
    let config = cloak_netstack::Config {
        gateway: netns::GATEWAY,
        prefix: 24,
        mtu: netns::MTU,
    };
    let tun =
        cloak_netstack::Tun::from_fd(tun, netns::TUN_NAME).map_err(|e| format!("tunnel: {e}"))?;
    let stats = cloak_netstack::run(std::sync::Arc::new(policy), config, tun, stop)
        .await
        .map_err(|e| format!("tunnel: {e}"))?;

    let status = status_rx
        .await
        .map_err(|_| "lost track of the program".to_string())?
        .map_err(|_| "lost track of the program".to_string())?
        .map_err(|e| e.to_string())?;

    // A program that quits at once without touching the network, successfully,
    // has probably handed its work to a copy of itself running outside the
    // tunnel (browsers, editors and chat apps do this).
    if status.success()
        && started.elapsed() < std::time::Duration::from_secs(5)
        && stats.connections == 0
        && stats.dns_queries == 0
    {
        let name = command
            .first()
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_default();
        eprintln!(
            "cloak-tunnel: warning: `{name}` exited right away without making any connection.\n\
             If it's an app that keeps a single instance (Firefox, Chrome, VS Code…) and one \
             was already running, it handed the job to that instance, which is NOT using the \
             VPN. Start it with its own profile instead, e.g. \
             `firefox --no-remote -P <profile>`."
        );
    }
    Ok(exit_code(status))
}

#[cfg(target_os = "linux")]
fn exit_code(status: std::process::ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => ExitCode::from(code as u8),
        (None, Some(signal)) => ExitCode::from(128 + signal as u8),
        _ => ExitCode::from(1),
    }
}

async fn relay_stdio(stream: cloak_reqwest::Stream) -> io::Result<()> {
    let cloak_reqwest::Stream { tx, mut rx } = stream;
    let upload = async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = stdin.read(&mut buf).await?;
            if n == 0 {
                return io::Result::Ok(()); // dropping `tx` half-closes
            }
            tx.send(Bytes::copy_from_slice(&buf[..n])).await?;
        }
    };
    let download = async move {
        let mut stdout = tokio::io::stdout();
        while let Some(data) = rx.recv().await {
            stdout.write_all(&data).await?;
            stdout.flush().await?;
        }
        io::Result::Ok(())
    };
    // The connection is over when the remote side is done sending; stdin
    // ending first only half-closes it.
    tokio::pin!(upload, download);
    tokio::select! {
        result = &mut download => result,
        result = &mut upload => {
            result?;
            download.await
        }
    }
}

/// Sends connections through the VPN pool, except blocked and direct hosts.
struct Policy {
    connector: Connector,
    filter: Option<Filter>,
    direct: Vec<String>,
}

impl cloak_netstack::Handler for Policy {
    fn connect(
        &self,
        flow: cloak_netstack::Flow,
    ) -> cloak_netstack::BoxFuture<io::Result<cloak_netstack::Upstream>> {
        let connector = self.connector.clone();
        let (host, port) = (flow.target(), flow.dst.port());
        let direct = flow.host.as_deref().is_some_and(|h| {
            self.direct
                .iter()
                .any(|p| cloak_policy::host_matches(p, &h.to_ascii_lowercase()))
        });
        Box::pin(async move {
            let result = if direct {
                tracing::info!("{host}:{port} direct");
                // --direct-host matched, but an onion address never
                // reaches DNS.
                match cloak_reqwest::onion::check(&host) {
                    Ok(()) => tokio::net::TcpStream::connect((host.as_str(), port))
                        .await
                        .map(cloak_netstack::Upstream::Tcp),
                    Err(e) => Err(e),
                }
            } else {
                connector
                    .connect(&host, port)
                    .await
                    .map(cloak_netstack::Upstream::Vpn)
            };
            if let Err(e) = &result {
                tracing::info!("{host}:{port}: {e}");
            }
            result
        })
    }

    fn dns(&self, name: &str) -> cloak_netstack::DnsVerdict {
        // Off Tor, an onion address gets "no such name" here and now: the
        // VPN's resolver would only learn of it.
        if !self.connector.is_tor() && cloak_reqwest::onion::is_onion(name) {
            tracing::info!("{}", cloak_reqwest::onion::message(name));
            return cloak_netstack::DnsVerdict::Block;
        }
        match self.filter.as_ref().and_then(|f| f.check(name)) {
            Some(list) => {
                tracing::info!("blocked {name} ({list})");
                cloak_netstack::DnsVerdict::Block
            }
            None => cloak_netstack::DnsVerdict::Answer,
        }
    }
}
