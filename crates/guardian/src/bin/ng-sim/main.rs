mod demo;
mod worker;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    match (command.as_deref().and_then(|s| s.to_str()), args.next()) {
        (Some("demo"), None) => demo::run(),
        (Some("__worker"), None) => match worker::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("worker: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("Usage: ng-sim demo");
            ExitCode::from(2)
        }
    }
}
