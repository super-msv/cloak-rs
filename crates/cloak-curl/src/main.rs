fn main() -> std::process::ExitCode {
    cloak_curl::main_from(std::env::args_os().collect())
}
