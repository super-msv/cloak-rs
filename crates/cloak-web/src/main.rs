//! `cloak-web fetch URL…` and `cloak-web search QUERY`: the same as
//! `cloak fetch` and `cloak search`.

fn main() -> std::process::ExitCode {
    cloak_reqwest::crash::no_core_dumps();
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // First of all: whether the kill switch is blocking the internet.
    cloak_vpn::print_notice(&args, false);
    if let Some(first) = args.first_mut() {
        *first = "cloak-web".into();
    }
    cloak_web::cli::main_from(args)
}
