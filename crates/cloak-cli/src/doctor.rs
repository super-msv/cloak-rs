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
    after_help = "Every request goes through the VPN. The echo services used are \
                  api.ipify.org (your address) and bash.ws (which DNS servers \
                  looked up a test name). Like every cloak command, it first \
                  fetches your VPN provider's public server list. Exit status: \
                  1 if any check failed."
)]
struct Args {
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
    if !args.json {
        eprintln!("Checking; this takes a few seconds...");
    }
    let checks = runtime.block_on(doctor::run(&args.vpn, args.compare_direct, &warnings));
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
