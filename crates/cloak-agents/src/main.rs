//! `cloak-agents`: `cloak agent …`, and `cloak-agents mcp` for the MCP
//! server, without the rest of cloak.

use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    cloak_reqwest::crash::no_core_dumps();
    let mut args: Vec<OsString> = std::env::args_os().collect();
    // First of all: whether the kill switch is blocking the internet.
    cloak_vpn::print_notice(&args, false);
    args[0] = "cloak-agents".into();
    cloak_agents::cli::main_from(args)
}
