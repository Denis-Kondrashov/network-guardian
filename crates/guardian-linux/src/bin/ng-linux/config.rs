use guardian_config::{Change, Config, RecoveryOption, Route};
use guardian_linux::user_store;
use serde_json::{json, Value};
use std::io::{self, Write};

pub const USAGE: &str = "ng-linux config init | show [--json] | validate [--json] | path [--json]
ng-linux config restore --confirm
ng-linux route add NAME | list [--json] | show NAME [--json]
ng-linux route rename NAME NEW | enable NAME | disable NAME | remove NAME
ng-linux route set NAME --auto-restart true|false
ng-linux route set NAME --initial-delay|--max-delay|--stable-secs SECONDS
ng-linux app --help  (правила для дерева приложения)
ng-linux state show [--json]
Перед удалением отключите маршрут. Изменения профиля не запускают Engine.";

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, USAGE)
}

fn row(route: &Route) -> Value {
    json!({"id":route.id,"name":route.name,"enabled":route.enabled,
        "server_id":route.server_id,"recovery":route.recovery,
        "configuration_status":route.configuration_status()})
}
fn show(out: &mut impl Write, r: &Route, json: bool) -> io::Result<()> {
    if json {
        return writeln!(out, "{}", row(r));
    }
    let p = r.recovery;
    writeln!(
        out,
        "ID {} · {} · enabled={} · {}",
        r.id,
        r.name,
        r.enabled,
        r.configuration_status()
    )?;
    writeln!(
        out,
        "Auto restart={} · задержка {}–{} с · стабильность {} с",
        p.auto_restart, p.initial_delay_secs, p.max_delay_secs, p.stable_secs
    )?;
    if let Some(id) = r.server_id {
        writeln!(out, "Server ID {id}")?;
    }
    Ok(())
}

fn list(out: &mut impl Write, c: &Config, json: bool) -> io::Result<()> {
    if json {
        return writeln!(
            out,
            "{}",
            json!({"revision":c.revision,"routes":c.routes.iter().map(row).collect::<Vec<_>>()})
        );
    }
    let width = c
        .routes
        .iter()
        .map(|r| r.name.chars().count())
        .max()
        .unwrap_or(0)
        .max(8);
    writeln!(
        out,
        "{:<7} {:width$}  Enabled  Auto restart  Configuration status",
        "ID", "Name"
    )?;
    for r in &c.routes {
        writeln!(
            out,
            "{:<7} {:width$}  {:<7}  {:<12}  {}",
            r.id,
            r.name,
            r.enabled,
            r.recovery.auto_restart,
            r.configuration_status()
        )?;
    }
    Ok(())
}

fn setting(flag: &str, value: &str) -> io::Result<RecoveryOption> {
    let seconds = || value.parse::<u64>().map_err(|_| invalid());
    Ok(match flag {
        "--auto-restart" => RecoveryOption::AutoRestart(value.parse().map_err(|_| invalid())?),
        "--initial-delay" => RecoveryOption::Initial(seconds()?),
        "--max-delay" => RecoveryOption::Maximum(seconds()?),
        "--stable-secs" => RecoveryOption::Stable(seconds()?),
        _ => return Err(invalid()),
    })
}

pub fn run(out: &mut impl Write, args: &[&str]) -> io::Result<()> {
    if matches!(args, [_, "--help"]) {
        return writeln!(out, "{USAGE}");
    }
    let store = user_store()?;
    let load = || store.load().map_err(io::Error::other);
    let json = args.last() == Some(&"--json");
    match args {
        ["config", "path"] | ["config", "path", "--json"] => {
            let (config, backup, state) =
                (store.config_path(), store.backup_path(), store.state_path());
            if json {
                writeln!(
                    out,
                    "{}",
                    json!({"config":config.to_str(),"backup":backup.to_str(),"state":state.to_str()})
                )
            } else {
                writeln!(
                    out,
                    "Config  {}\nBackup  {}\nState   {}",
                    config.display(),
                    backup.display(),
                    state.display()
                )
            }
        }
        ["config", "init"] => {
            let (_, created) = store.init().map_err(io::Error::other)?;
            writeln!(
                out,
                "{} {}",
                if created {
                    "Создана конфигурация"
                } else {
                    "Сохранена существующая конфигурация"
                },
                store.config_path().display()
            )
        }
        ["config", "show"] | ["config", "show", "--json"] => {
            let config = load()?;
            if json {
                writeln!(out, "{}", json!(config))
            } else {
                write!(out, "{}", config.to_toml().map_err(io::Error::other)?)
            }
        }
        ["config", "validate"] | ["config", "validate", "--json"] => {
            let config = load()?;
            if json {
                writeln!(
                    out,
                    "{}",
                    json!({"valid":true,"version":config.version,"revision":config.revision})
                )
            } else {
                writeln!(
                    out,
                    "Конфигурация корректна. Версия {}, ревизия {}, маршрутов {}.",
                    config.version,
                    config.revision,
                    config.routes.len()
                )
            }
        }
        ["config", "restore", "--confirm"] => {
            let (c, saved) = store.restore().map_err(io::Error::other)?;
            if let Some(path) = saved {
                writeln!(out, "Повреждённый файл сохранён в {}", path.display())?;
            }
            writeln!(
                out,
                "Восстановлены настройки из резервной копии. Ревизия {}.",
                c.revision
            )
        }
        ["state", "show"] | ["state", "show", "--json"] => {
            let history = store.history().map_err(io::Error::other)?;
            if json {
                writeln!(out, "{}", json!({"observed":"unknown","history":history}))
            } else {
                writeln!(out, "Состояние ОС не проверено.")?;
                if let Some(h) = history {
                    writeln!(
                        out,
                        "Снимок для ревизии {}. Исторические данные:",
                        h.config_revision
                    )?;
                    for r in h.routes {
                        writeln!(
                            out,
                            "ID {} · поколение {} · завершений {}",
                            r.id, r.generation, r.exits
                        )?;
                    }
                }
                Ok(())
            }
        }
        ["route", "list"] | ["route", "list", "--json"] => list(out, &load()?, json),
        ["route", "show", name] | ["route", "show", name, "--json"] => show(
            out,
            load()?.route(name).map_err(io::Error::other)?,
            args.len() == 4,
        ),
        _ => {
            let change = match args {
                ["route", "add", name] => Change::Add(name),
                ["route", "rename", name, new] => Change::Rename(name, new),
                ["route", "enable", name] => Change::Enable(name, true),
                ["route", "disable", name] => Change::Enable(name, false),
                ["route", "remove", name] => Change::Remove(name),
                ["route", "set", name, flag, value] => {
                    Change::Recovery(name, setting(flag, value)?)
                }
                _ => return Err(invalid()),
            };
            let c = store.change(change).map_err(io::Error::other)?;
            writeln!(out, "Сохранено. Ревизия {}.", c.revision)
        }
    }
}
