//! `cloak`: every cloak tool behind one command.

use std::ffi::OsString;
use std::process::ExitCode;

mod commands;
mod desktop;
mod doctor;
mod vault;
mod wipe;

use commands::{SEND, VPN, WEB};

const HELP: &str = "\
cloak: every connection through a different VPN tunnel

Usage: cloak <COMMAND> [ARGS]...

Start here
  setup                Save your VPN provider's credentials, step by step
  vault                Your encrypted settings: where the key is, edit a file,
                       lock them with a passphrase (and a duress one)
  wipe --now           Destroy your encrypted settings at once
  doctor               Check for leaks: your address, DNS, IPv6, the system
                       VPN and your settings (--compare-direct, --json)
  desktop              Open the desktop app
  doctor --leaks       A self-contained leak test: every path's exit, DNS,
                       IPv6, WebRTC, the kill switch with the tunnel gone

Requests
  curl URL...          Fetch URLs, curl-style (`cloak curl --help`)
  fetch URL...         Read web pages as clean Markdown (--json, --raw)
  search QUERY         Search several engines at once, each over its own exit

Coding
  code [PROMPT]        A coding agent in this folder: cloud models through the
                       VPN or Tor, local ones directly, commands sandboxed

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
  backup FILE          Your identity and contacts in one file, with a
                       passphrase; `cloak restore FILE` puts them back
  relay                Run your own relay for these

Agents (MCP clients, coding agents)
  mcp                  An MCP server with cloak's agent tools (web, seal,
                       memory; --tools adds send, open, secrets)
  agent log            What agents did: every request, message, opened file
  agent profile        What each agent may reach, how much, by which route
  agent secret add NAME --host HOST
                       A credential agents may use without seeing it
  agent memory         An agent's encrypted memory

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
  app NAME --profile P|--direct|--block
                       Route one app (`app list`, `app running`)
  reset, unlist, reload, blocklists, check, config-example
  help kill-switch     Internet blocked? The kill switch, and how to lift
                       it, all offline (also `help offline`)

Each tool also has its own command: cloak-curl, cloak-tunnel, cloak-vpn,
cloak-code.
`cloak tunnel …` and `cloak vpn …` reach their full command lines.
`cloak <COMMAND> --help` for details.
";

const SETUP_HELP: &str = "\
cloak setup: save your VPN provider's credentials, step by step

Usage: cloak setup

It asks which VPN provider you have, takes the WireGuard file you downloaded
from it (or the values by hand), saves the credentials in your settings
folder, then fetches your address through the VPN to test them. Run it as
root (Administrator on Windows) to set up the system-wide VPN (`cloak up`).
";

/// `cloak mcp`: cloak-agents' server, with cloak code's computer tool
/// (`--computer`, Linux).
fn mcp(args: Vec<OsString>) -> ExitCode {
    cloak_agents::cli::mcp_main_with(
        args,
        Box::new(|extra: &cloak_agents::tool::Extra| {
            #[cfg(target_os = "linux")]
            return cloak_code::computer::mcp::tools(extra);
            #[cfg(not(target_os = "linux"))]
            if extra.computer {
                Err("the computer tool's sandboxed desktop is Linux only for now".into())
            } else {
                Ok(Vec::new())
            }
        }),
    )
}

/// `cloak setup`, then a test through the new credentials. `args` are what
/// follows `setup`: only `--help` is taken.
fn setup(args: &[OsString]) -> ExitCode {
    match args.first().and_then(|a| a.to_str()) {
        None => {}
        Some("-h" | "--help" | "help") if args.len() == 1 => {
            print!("{SETUP_HELP}");
            return ExitCode::SUCCESS;
        }
        Some(_) => {
            eprint!("cloak setup: it takes no arguments\n\n{SETUP_HELP}");
            return ExitCode::from(2);
        }
    }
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
    // Before anything (no threads, no output): `cloak code` runs commands
    // in a sandbox by starting this program again as its helper.
    cloak_code::sandbox::helper_main();
    // `cloak doctor --leaks` tests the kill switch in a throwaway network
    // namespace by starting this program again there.
    cloak_vpn::leaks::probe_main();
    // Nothing of what's in memory (vault keys, messages) in a crash dump.
    cloak_reqwest::crash::no_core_dumps();
    let args: Vec<OsString> = std::env::args_os().collect();
    // First of all, on every command: whether the kill switch is blocking
    // the internet, and how to get out.
    let words = args.get(1..).unwrap_or_default();
    if !cloak_vpn::is_service_run(words) {
        cloak_vpn::print_notice(&args, cloak_vpn::shows_healthy_notice(words));
    }
    if let Some(text) = cloak_vpn::kill_switch_help(words) {
        print!("{text}");
        return ExitCode::SUCCESS;
    }
    // On Windows, everything but the service (whose dispatcher wants the
    // main thread) runs on a thread with room: Windows gives the main
    // thread 1 MiB, which the command line's parser and the futures
    // polled there outgrow. Elsewhere the main thread has 8 MiB, and must
    // stay the only thread: `cloak run` makes its network namespace with
    // unshare, which a process with threads can't.
    if !cfg!(windows) || cloak_vpn::is_service_run(words) {
        return run(args);
    }
    let big = std::thread::Builder::new()
        .name("main".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || run(args));
    match big {
        Ok(t) => t.join().unwrap_or_else(|e| std::panic::resume_unwind(e)),
        Err(e) => {
            eprintln!("cloak: couldn't start: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut args: Vec<OsString>) -> ExitCode {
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
        "setup" => setup(&rest(2, "cloak setup")[1..]),
        "vault" => vault::main(rest(2, "cloak vault")),
        "wipe" => wipe::main(rest(2, "cloak wipe")),
        "agent" => cloak_agents::cli::main_from(rest(2, "cloak agent")),
        "mcp" => mcp(rest(2, "cloak mcp")),
        "doctor" => doctor::main(rest(2, "cloak doctor")),
        "desktop" => desktop::main(rest(2, "cloak desktop")),
        "tunnel" => cloak_tunnel::main_from(rest(2, "cloak tunnel"), &["tunnel"]),
        "run" | "socks" | "connect" => cloak_tunnel::main_from(rest(1, "cloak"), &["tunnel"]),
        "vpn" => cloak_vpn::main_from(rest(2, "cloak vpn"), &["vpn"]),
        "code" => {
            ExitCode::from(cloak_code::cli::main_from(rest(2, "cloak code"), &["code"]) as u8)
        }
        c if SEND.contains(&c) => cloak_send::main_from(rest(1, "cloak")),
        c if WEB.contains(&c) => cloak_web::cli::main_from(rest(1, "cloak")),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Every cloak-send command is reachable as `cloak <command>`.
    #[test]
    fn hands_on_every_send_command() {
        for name in cloak_send::command_names() {
            assert!(
                SEND.contains(&name.as_str()),
                "`cloak {name}` isn't handed on"
            );
        }
    }

    /// Every cloak-web command is reachable as `cloak <command>`.
    #[test]
    fn hands_on_every_web_command() {
        for name in cloak_web::cli::command_names() {
            assert!(
                WEB.contains(&name.as_str()),
                "`cloak {name}` isn't handed on"
            );
        }
    }
}
