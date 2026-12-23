mod demo;
mod output;
mod supervise;

use std::{
    io::{self, IsTerminal, Read, Write},
    process::ExitCode,
};

const HELP: &str = "ng-linux — наблюдение за собственными процессами Engine
Использование: ng-linux demo [--json] | supervise [--json] | --help | --version
Демо запускает собственные дочерние процессы без сети. Сетевая защита не активируется.";

// No arguments, network, output or descendants. Closing the parent's
// private pipe also releases this child if the demo is interrupted.
fn worker() -> io::Result<()> {
    let mut input = io::stdin().lock();
    if input.is_terminal() || input.read(&mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (cmd, option, extra) = (args.next(), args.next(), args.next());
    let mut out = io::stdout().lock();
    let executable = std::path::Path::new("/proc/self/exe");
    let result = match (cmd.as_deref().and_then(|s| s.to_str()), option, extra) {
        (Some("--help"), None, None) => writeln!(out, "{HELP}"),
        (Some("--version"), None, None) => writeln!(out, "ng-linux {}", env!("CARGO_PKG_VERSION")),
        (Some("demo"), None, None) => demo::run(executable, &mut out, false),
        (Some("demo"), Some(flag), None) if flag == "--json" => {
            demo::run(executable, &mut out, true)
        }
        (Some("supervise"), None, None) => supervise::run(executable, &mut out, false),
        (Some("supervise"), Some(flag), None) if flag == "--json" => {
            supervise::run(executable, &mut out, true)
        }
        (Some("__engine"), None, None) => worker(),
        (Some("__engine-fail"), None, None) => {
            // Keep EOF cancellation available even before the planned fault.
            std::thread::Builder::new()
                .spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    std::process::exit(17);
                })
                .and_then(|_| worker())
        }
        _ => {
            let _ = writeln!(io::stderr(), "Неверные аргументы. {HELP}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = result.and_then(|()| out.flush()) {
        let _ = writeln!(io::stderr(), "ng-linux: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
