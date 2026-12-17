//! `cloak`: every cloak tool behind one command.

use std::ffi::OsString;
use std::process::ExitCode;

const HELP: &str = "\
cloak: every connection through a different VPN tunnel

Usage: cloak <COMMAND> [ARGS]...

Requests
  curl URL...          Fetch URLs, curl-style (`cloak curl --help`)

One program
  run -- PROGRAM...    Run a program with all its traffic through the VPN
  socks                A local SOCKS5 proxy into the VPN
  connect HOST PORT    One connection on stdin/stdout (SSH ProxyCommand)

The whole system (Linux, root to start)
  up / down            Start or stop the system-wide VPN
  status               What it's doing
  monitor [PATTERN]    Watch every connection live
  set --country ch     Change VPN options while running
  pause / resume       Pause the VPN or blocking (e.g. `pause blocking 10m`)
  block on|off|add|remove
                       Ad, tracker and malware blocking
  allow / deny HOST    Your own allow and deny lists
  explain HOST         Where a connection would go, and why
  reset, unlist, reload, blocklists, check, config-example

Each tool also has its own command: cloak-curl, cloak-tunnel, cloak-vpn.
`cloak tunnel …` and `cloak vpn …` reach their full command lines.
`cloak <COMMAND> --help` for details.
";

const VPN: &[&str] = &[
    "up",
    "down",
    "status",
    "set",
    "reset",
    "pause",
    "resume",
    "block",
    "allow",
    "deny",
    "unlist",
    "explain",
    "monitor",
    "reload",
    "blocklists",
    "check",
    "config-example",
];

fn main() -> ExitCode {
    let mut args: Vec<OsString> = std::env::args_os().collect();
    let command = args
        .get(1)
        .and_then(|a| a.to_str())
        .unwrap_or("")
        .to_string();
    let mut rest = |skip: usize, name: &str| -> Vec<OsString> {
        let mut v = vec![OsString::from(name)];
        v.extend(args.drain(skip..));
        v
    };
    match command.as_str() {
        "curl" => cloak_curl::main_from(rest(2, "cloak curl")),
        "tunnel" => cloak_tunnel::main_from(rest(2, "cloak tunnel"), &["tunnel"]),
        "run" | "socks" | "connect" => cloak_tunnel::main_from(rest(1, "cloak"), &["tunnel"]),
        "vpn" => cloak_vpn::main_from(rest(2, "cloak vpn"), &["vpn"]),
        c if VPN.contains(&c) => cloak_vpn::main_from(rest(1, "cloak"), &["vpn"]),
        "-V" | "--version" | "version" => {
            println!("cloak {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "" | "-h" | "--help" | "help" => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        other => {
            eprint!("cloak: unknown command `{other}`\n\n{HELP}");
            ExitCode::from(2)
        }
    }
}
