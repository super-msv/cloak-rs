//! `cloak doctor`: looks for leaks and loose settings, and says what it
//! found in plain words. The checks are [`cloak_vpn::doctor`]'s, which the
//! desktop app runs too.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::Parser;
use cloak_reqwest::cli::VpnArgs;
use cloak_vpn::doctor::{self, Level};

#[derive(Parser, Debug)]
#[command(
    name = "cloak doctor",
    about = "Check for leaks: your address, DNS, IPv6, the system VPN and your settings",
    // Not VpnArgs' documentation, which clap would otherwise show here.
    long_about = None,
    after_help = "Every request goes through the VPN. The echo services used are \
                  api.ipify.org (your address) and bash.ws (which DNS servers \
                  looked up a test name). Like every cloak command, it uses your \
                  VPN providers' public server lists, from the cache when there \
                  is one (only the very first run fetches them directly; later \
                  ones refresh them through the VPN). Exit status: 1 if any \
                  check failed.\n\n\
                  --leaks runs a leak test that asks no outside site: where each \
                  of cloak's paths exits (cloak's own echo, through the VPN only), \
                  DNS and IPv6 as this computer routes them, the sockets talking to \
                  DNS servers directly, WebRTC's UDP, the system VPN's firewall \
                  rules, and the kill switch with the tunnel gone (Linux: in a \
                  throwaway network namespace, never on the real system). \
                  --offline leaves out the exit checks, the only ones that send \
                  anything."
)]
struct Args {
    /// The self-contained leak test: a pass/fail list with how to fix each
    /// failure.
    #[arg(long)]
    leaks: bool,

    /// With --leaks: send nothing at all (no exit checks).
    #[arg(long, requires = "leaks")]
    offline: bool,

    /// With --leaks: the address echo to ask, through the VPN (one that
    /// answers with the address it sees, as text).
    #[arg(long, value_name = "URL", requires = "leaks", default_value = cloak_vpn::leaks::ECHO)]
    echo: String,

    /// Also fetch your address directly, without the VPN, to compare it
    /// with the VPN's and with the DNS servers seen. The echo service then
    /// sees your real address.
    #[arg(long)]
    compare_direct: bool,

    /// Print the results as JSON.
    #[arg(long)]
    json: bool,

    #[command(flatten)]
    vpn: VpnArgs,
}

pub fn main(args: Vec<OsString>) -> ExitCode {
    // Once for --help and mistakes, before reading any settings...
    if let Err(e) = Args::try_parse_from(&args) {
        e.exit();
    }
    // ...and again with ~/.config/cloak/*.env loaded (that also encrypts
    // plaintext files there, as every cloak command does).
    let warnings = cloak_reqwest::envfile::load_default();
    let args = match Args::try_parse_from(&args) {
        Ok(a) => a,
        Err(e) => e.exit(),
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cloak doctor: {e}");
            return ExitCode::from(2);
        }
    };
    if args.leaks {
        return leaks(&runtime, &args);
    }
    if !args.json {
        eprintln!("Checking; this takes a few seconds...");
    }
    let mut checks = runtime.block_on(doctor::run(&args.vpn, args.compare_direct, &warnings));
    // Which way messaging would go: through the VPN, over Tor, or directly.
    checks.push(match cloak_send::messaging_path(&args.vpn) {
        Ok((text, true)) => doctor::Check {
            id: "messaging",
            level: Level::Ok,
            text,
        },
        Ok((text, false)) => doctor::Check {
            id: "messaging",
            level: Level::Warn,
            text,
        },
        Err(text) => doctor::Check {
            id: "messaging",
            level: Level::Fail,
            text,
        },
    });
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&doctor::to_json(&checks)).unwrap_or_default()
        );
    } else {
        print!("{}", doctor::to_text(&checks));
    }
    if checks.iter().any(|c| c.level == Level::Fail) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// `cloak doctor --leaks`.
fn leaks(runtime: &tokio::runtime::Runtime, args: &Args) -> ExitCode {
    use cloak_vpn::leaks::{self, Verdict};
    use std::io::IsTerminal;
    if !args.json {
        eprintln!(
            "Looking for leaks; this takes a few seconds{}...",
            if args.offline {
                " (nothing is sent)"
            } else {
                " (only the exit checks send anything, through the VPN)"
            }
        );
    }
    let facts = runtime.block_on(leaks::gather(&leaks::Options {
        offline: args.offline,
        echo: args.echo.clone(),
        vpn: &args.vpn,
    }));
    let findings = leaks::judge(&facts);
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&leaks::to_json(&findings)).unwrap_or_default()
        );
    } else {
        let colors = cloak_reqwest::style::Colors::for_terminal(std::io::stdout().is_terminal());
        print!("{}", leaks::to_text(&findings, colors));
    }
    if findings.iter().any(|f| f.verdict == Verdict::Fail) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
