//! `cloak`: every cloak tool behind one command.

use std::ffi::OsString;
use std::process::ExitCode;

mod doctor;
mod vault;

const HELP: &str = "\
cloak: every connection through a different VPN tunnel

Usage: cloak <COMMAND> [ARGS]...

Start here
  setup                Save your VPN provider's credentials, step by step
  vault                Your encrypted settings: where the key is, edit a file
  doctor               Check for leaks: your address, DNS, IPv6, the system
                       VPN and your settings (--compare-direct, --json)

Requests
  curl URL...          Fetch URLs, curl-style (`cloak curl --help`)

One program
  run -- PROGRAM...    Run a program with all its traffic through the VPN (Linux)
  socks                A local SOCKS5 proxy into the VPN
  connect HOST PORT    One connection on stdin/stdout (SSH ProxyCommand)

End to end encrypted, with a short code or a contact
  send FILE|FOLDER|-   Send to someone; they run `cloak receive CODE`
  receive [CODE]       Receive with a code, or collect what contacts left you
                       (--watch keeps watching, --notify shows notifications)
  chat [CODE|NAME]     Start a chat, or join one
  pair [CODE]          Pair once; then `send --to NAME`, `receive --from NAME`,
                       `chat NAME` need no code, and work while they're offline
  message NAME TEXT    Leave a message for a contact
  share PORT           Share a local port (web server, SSH...); they open it
                       with `cloak receive`
  seal FILE --to NAME  Encrypt a file for contacts (or --passphrase), to send
                       any way; `cloak open FILE.age` opens it
  contacts             Who you've paired with
  group new NAME ...   A group of contacts; then `msg @NAME`, `chat @NAME`,
                       `send FILE --to @NAME`
  devices link [CODE]  Use the same identity on another device too
  relay                Run your own relay for these

The whole system (root or Administrator to start)
  up / down            Start or stop the system-wide VPN
  service install      Start it at boot (`service uninstall` to stop that)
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
    "service",
];

/// `cloak setup`, then a test through the new credentials.
fn setup() -> ExitCode {
    let dir = match cloak_vpn::setup() {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("cloak setup: {e}");
            return ExitCode::from(1);
        }
    };
    eprintln!("\nTesting: fetching your address through the VPN...");
    // SAFETY: single-threaded; nothing else reads the environment yet.
    unsafe { std::env::set_var("CLOAK_CONFIG_DIR", &dir) };
    let code = cloak_curl::main_from(
        [
            "cloak curl",
            "-sS",
            "--max-time",
            "30",
            "https://api.ipify.org",
        ]
        .map(OsString::from)
        .to_vec(),
    );
    if code == ExitCode::SUCCESS {
        eprintln!(
            "\n\nThat's the address websites see now. Next: `cloak curl URL`, or \
             `sudo cloak up` for the whole system (Administrator terminal on Windows)."
        );
    } else {
        eprintln!("\nThe test didn't get through; run `cloak setup` again to fix the details.");
    }
    code
}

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
        "setup" => setup(),
        "vault" => vault::main(rest(2, "cloak vault")),
        "doctor" => doctor::main(rest(2, "cloak doctor")),
        "tunnel" => cloak_tunnel::main_from(rest(2, "cloak tunnel"), &["tunnel"]),
        "run" | "socks" | "connect" => cloak_tunnel::main_from(rest(1, "cloak"), &["tunnel"]),
        "vpn" => cloak_vpn::main_from(rest(2, "cloak vpn"), &["vpn"]),
        "send" | "receive" | "chat" | "pair" | "message" | "msg" | "share" | "seal" | "open"
        | "group" | "devices" | "contacts" | "relay" => cloak_send::main_from(rest(1, "cloak")),
        c if VPN.contains(&c) => cloak_vpn::main_from(rest(1, "cloak"), &["vpn"]),
        "-V" | "--version" | "version" => {
            // Release builds say which channel they're from.
            match option_env!("CLOAK_BUILD") {
                Some(build) => println!("cloak {} ({build})", env!("CARGO_PKG_VERSION")),
                None => println!("cloak {}", env!("CARGO_PKG_VERSION")),
            }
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
