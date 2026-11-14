#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    cprm::cli(&std::env::args().collect::<Vec<_>>())
}
