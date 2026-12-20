fn main() -> std::process::ExitCode {
    cloak_reqwest::crash::no_core_dumps();
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // First of all: whether the kill switch is blocking the internet.
    let rest = args.get(1..).unwrap_or_default();
    if !cloak_vpn::is_service_run(rest) {
        cloak_vpn::print_notice(&args, cloak_vpn::shows_healthy_notice(rest));
    }
    cloak_vpn::main_from(args, &[])
}
