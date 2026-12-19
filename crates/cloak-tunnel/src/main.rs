fn main() -> std::process::ExitCode {
    cloak_reqwest::crash::no_core_dumps();
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // First of all: whether the kill switch is blocking the internet.
    #[cfg(feature = "notice")]
    cloak_vpn::print_notice(&args, false);
    cloak_tunnel::main_from(args, &[])
}
