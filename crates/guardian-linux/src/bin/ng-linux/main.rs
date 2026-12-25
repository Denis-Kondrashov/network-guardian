mod app;
mod config;
mod demo;
mod foreground;
mod management;
mod output;
mod supervise;

use std::{
    io::{self, IsTerminal, Read, Write},
    process::ExitCode,
};

const HELP: &str = "ng-linux — наблюдение за собственными процессами Engine
Использование: ng-linux demo [--json] | supervise [--json] | --help | --version
ng-linux run --local-engine [--json]  (apps, app status ID, groups, group status ID, group tree ID, status, start, stop, restart, reload, help, quit)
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
    let raw: Vec<_> = std::env::args_os().skip(1).collect();
    let mut args = raw.iter();
    let (cmd, option, extra) = (args.next(), args.next(), args.next());
    let mut out = io::stdout().lock();
    let executable = std::path::Path::new("/proc/self/exe");
    let result = match (cmd.and_then(|s| s.to_str()), option, extra) {
        (Some("--help"), None, None) => writeln!(out, "{HELP}\n{}", config::USAGE),
        (Some("--version"), None, None) => writeln!(out, "ng-linux {}", env!("CARGO_PKG_VERSION")),
        (Some("app" | "config" | "route" | "state"), _, _) => {
            let parsed: Option<Vec<_>> = raw.iter().map(|s| s.to_str()).collect();
            match parsed {
                Some(args) if args.first() == Some(&"app") => app::run(&mut out, &args[1..]),
                Some(args) => config::run(&mut out, &args),
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Аргументы должны быть в UTF-8",
                )),
            }
        }
        (Some("run"), Some(mode), flag)
            if mode == "--local-engine" && raw.len() <= 3 && flag.is_none_or(|f| f == "--json") =>
        {
            foreground::run(executable, &mut out, flag.is_some())
        }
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
        if raw.first().is_some_and(|a| a == "app") && raw.last().is_some_and(|a| a == "--json") {
            let _ = writeln!(
                io::stderr(),
                "{}",
                serde_json::json!({"errors":[e.to_string()]})
            );
        } else {
            let _ = writeln!(io::stderr(), "ng-linux: {e}");
        }
        return if e.kind() == io::ErrorKind::InvalidInput {
            ExitCode::from(2)
        } else {
            ExitCode::FAILURE
        };
    }
    ExitCode::SUCCESS
}
