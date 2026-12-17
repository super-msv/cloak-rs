fn main() -> std::process::ExitCode {
    cloak_tunnel::main_from(std::env::args_os().collect(), &[])
}
