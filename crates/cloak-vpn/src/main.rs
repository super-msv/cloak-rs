fn main() -> std::process::ExitCode {
    cloak_vpn::main_from(std::env::args_os().collect(), &[])
}
