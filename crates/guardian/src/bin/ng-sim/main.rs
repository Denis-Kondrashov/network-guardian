mod demo;
mod worker;
use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    match (command.as_deref().and_then(|s| s.to_str()), args.next()) {
        (Some("demo"), None) => demo::run(),
        (Some("__worker"), None) => match worker::run(std::io::stdout().lock()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "worker: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            let _ = writeln!(std::io::stderr(), "Usage: ng-sim demo");
            ExitCode::from(2)
        }
    }
}
