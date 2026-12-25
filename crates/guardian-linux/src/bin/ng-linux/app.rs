use guardian_config::{AppChange, ApplicationView, Change, ObservedAssignment, Selector};
use guardian_linux::user_store;
use serde_json::{json, Value};
use std::io::{self, Write};

const HELP: &str = "ng-linux app add NAME --route ROUTE --path PATH
ng-linux app list [--route ROUTE] [--json]
ng-linux app show NAME [--json]
ng-linux app rename NAME NEW
ng-linux app set NAME --route ROUTE
ng-linux app enable NAME
ng-linux app disable NAME --confirm
ng-linux app remove NAME --confirm
ng-linux app validate [--json]
Правило относится ко всему дереву. PATH — абсолютный путь Linux без аргументов.
Программы не запускаются. Изменения не переключают работающие группы.";

fn row(view: &ApplicationView<'_>, revision: u64) -> Value {
    let a = view.application;
    let assignment = view.assignment(ObservedAssignment::Unknown);
    json!({
        "revision":revision,"id":a.id,"name":a.name,"selector":a.selector,
        "identity":"unverified","route_id":a.rule.route_id,"route_name":view.route.name,
        "route_enabled":view.route.enabled,"enabled":a.rule.enabled,"scope":a.rule.scope,
        "desired":assignment.desired,"observed":assignment.observed,
        "application_state":assignment.state,"errors":[]
    })
}

fn print(out: &mut impl Write, view: &ApplicationView<'_>) -> io::Result<()> {
    let a = view.application;
    let Selector::Linux { path } = &a.selector;
    writeln!(
        out,
        "#{} {} · Linux {} → #{} {} · {} · {} · {:?}",
        a.id.0,
        a.name,
        path,
        view.route.id,
        view.route.name,
        if a.rule.enabled {
            "правило включено"
        } else {
            "правило отключено"
        },
        if view.route.enabled {
            "маршрут включён"
        } else {
            "маршрут отключён"
        },
        a.rule.scope
    )
}

pub fn run(out: &mut impl Write, args: &[&str]) -> io::Result<()> {
    if matches!(args, ["--help"]) {
        return writeln!(out, "{HELP}");
    }
    let store = user_store()?;
    let load = || store.load().map_err(io::Error::other);
    match args {
        ["validate"] | ["validate", "--json"] => {
            let c = load()?;
            if args.len() == 2 {
                writeln!(
                    out,
                    "{}",
                    json!({"valid":true,"revision":c.revision,"applications":c.applications.len(),"errors":[]})
                )
            } else {
                writeln!(out,"Ошибок конфигурации нет. Ревизия {}, приложений {}. Идентичность не проверялась.",c.revision,c.applications.len())
            }
        }
        ["list"]
        | ["list", "--json"]
        | ["list", "--route", _]
        | ["list", "--route", _, "--json"]
        | ["show", _]
        | ["show", _, "--json"] => {
            let c = load()?;
            let (views, json) = match args {
                ["show", name, ..] => {
                    let view = c.application_view(name).map_err(io::Error::other)?;
                    if args.len() == 3 {
                        return writeln!(out, "{}", row(&view, c.revision));
                    }
                    (vec![view], false)
                }
                ["list", "--route", route, ..] => (
                    c.application_views(Some(route)).map_err(io::Error::other)?,
                    args.len() == 4,
                ),
                _ => (
                    c.application_views(None).map_err(io::Error::other)?,
                    args.len() == 2,
                ),
            };
            if json {
                return writeln!(
                    out,
                    "{}",
                    json!({"revision":c.revision,
                    "applications":views.iter().map(|v|row(v,c.revision)).collect::<Vec<_>>() })
                );
            }
            for view in &views {
                print(out, view)?;
            }
            writeln!(out,"Ревизия {}. Показано {}. Ошибок конфигурации нет. Идентичность не проверена, применение неизвестно.",c.revision,views.len())
        }
        _ => {
            let edit = match args {
                ["add", name, "--route", route, "--path", path]
                | ["add", name, "--path", path, "--route", route] => AppChange::Add {
                    name,
                    route,
                    selector: Selector::Linux {
                        path: (*path).into(),
                    },
                },
                ["rename", name, new] => AppChange::Rename(name, new),
                ["set", name, "--route", route] => AppChange::SetRoute(name, route),
                ["enable", name] => AppChange::Enable(name, true),
                ["disable", name, "--confirm"] => AppChange::Enable(name, false),
                ["remove", name, "--confirm"] => AppChange::Remove(name),
                _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, HELP)),
            };
            let c = store
                .change(Change::Application(edit))
                .map_err(io::Error::other)?;
            writeln!(
                out,
                "Сохранено. Ревизия {}. Работающие группы не изменены.",
                c.revision
            )
        }
    }
}
