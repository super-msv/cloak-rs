fn main() {
    // First, before any threads: this may be the sandbox helper.
    cloak_code::sandbox::helper_main();
    cloak_reqwest::crash::no_core_dumps();
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // Whether the kill switch is blocking the internet, and how to get
    // out (not for the sandbox's helper, which never gets here).
    cloak_vpn::print_notice(&args, false);
    let code = cloak_code::cli::main(args);
    cloak_code::leftovers::clean_up();
    std::process::exit(code);
}
