use guardian_linux::{
    user_store, ApplicationManager, EnginePhase, EngineStatus, RouteStatus, EVENT_CAPACITY,
};
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
    sync::mpsc,
    thread,
    time::Duration,
};

const HELP: &str = "apps | app status ID | groups | group status ID | group tree ID | status [ID] | start ID | stop ID | restart ID | reload | help | quit";
const LOCAL: &str =
    "Локальный режим. Используются только помощники проекта. Сетевая защита не активирована.";

fn pid(s: EngineStatus) -> Option<u32> {
    s.pid.filter(|_| s.phase == EnginePhase::Running)
}

fn process(id: u32, s: EngineStatus) -> Value {
    let stats = s.stats;
    json!({
        "id":id,"state":format!("{:?}",s.phase),"desired_running":s.desired_running,
        "generation":s.instance.generation,"pid":pid(s),
        "resource_id":s.resource.map(|r|r.get()),"groups":s.groups,"auto_restart":s.auto_restart,
        "starts":stats.starts,"exits":stats.exits,"crashes":stats.crashes,
        "recoveries":stats.recoveries,"failures":stats.failures,
        "last_error":stats.last_error.map(|e|format!("{e:?}")),
        "stable":s.stable,"uptime_ms":s.uptime.as_millis(),
        "delay_ms":s.delay.map(|t|t.as_micros().div_ceil(1000)),
        "recovery_ms":stats.recovery_time.map(|t|t.as_millis()),
        "transport_ready":false,"route_confirmed":false,"network_protection":false
    })
}

fn route(row: &RouteStatus) -> Value {
    let r = &row.route;
    let mut value = process(r.id, row.engine.status);
    value["name"] = json!(r.name);
    value["enabled"] = json!(r.enabled);
    value["configuration_status"] = json!(r.configuration_status());
    value["recovery"] = json!(r.recovery);
    value
}

struct Output<'a, W> {
    out: &'a mut W,
    json: bool,
}

impl<W: Write> Output<'_, W> {
    fn send(&mut self, kind: &str, mut data: Value) -> io::Result<()> {
        data["event"] = json!(kind);
        data["mode"] = json!("local-engine");
        data["network_protection"] = json!(false);
        writeln!(self.out, "{data}")
    }

    fn message(&mut self, kind: &str, text: &str) -> io::Result<()> {
        if self.json {
            self.send(kind, json!({"message":text}))
        } else {
            writeln!(self.out, "{kind} · {text}")
        }
    }

    fn status(&mut self, app: &ApplicationManager, one: Option<RouteStatus>) -> io::Result<()> {
        let rows = if let Some(row) = one {
            vec![row]
        } else {
            app.engines().routes()?
        };
        let revision = app.revision();
        let groups = app.groups();
        let pending: Vec<_> = app.pending().iter().map(|k| k.number()).collect();
        let debt = groups.iter().filter(|g| g.cleanup_pending).count();
        if self.json {
            return self.send("Status",json!({"revision":revision,
                "guard_revision":app.guard_revision(),"unconfirmed_revision":app.engines().unconfirmed_revision(),"reload_error":app.reload_error(),
                "managed_groups":groups.len(),"pending":pending,"cleanup_pending":debt,
                "transport_ready":false,"network_ready":false,
                "history_error":app.engines().history_error(),"routes":rows.iter().map(route).collect::<Vec<_>>()}));
        }
        writeln!(
            self.out,
            "Ревизия {revision} · запусков / завершений / аварий / восстановлений"
        )?;
        writeln!(
            self.out,
            "Групп {} · ожидают {pending:?} · долг {debt} · транспорт и сеть не готовы",
            groups.len()
        )?;
        if let Some(id) = app.engines().unconfirmed_revision() {
            writeln!(self.out, "Ревизия {id} ожидает сверки")?;
        }
        if let Some(error) = app.reload_error() {
            writeln!(self.out, "Ошибка reload · {error}")?;
        }
        writeln!(
            self.out,
            "ID   Имя               Вкл   Авто  Цель     Процесс    PID     Покол.  Счётчики"
        )?;
        for row in rows {
            let r = row.route;
            let s = row.engine.status;
            let a = s.stats;
            writeln!(
                self.out,
                "{:<4} {:<17} {:<5} {:<5} {:<8} {:<10} {:<7} {:<7} {}/{}/{}/{}",
                r.id,
                r.name,
                r.enabled,
                s.auto_restart,
                if s.desired_running {
                    "Running"
                } else {
                    "Stopped"
                },
                format!("{:?}", s.phase),
                pid(s).map_or("-".into(), |p| p.to_string()),
                s.instance.generation,
                a.starts,
                a.exits,
                a.crashes,
                a.recoveries
            )?;
            writeln!(
                self.out,
                "     {} · время {} мс · стабильность {} · повтор {} · ошибка {}",
                r.configuration_status(),
                s.uptime.as_millis(),
                s.stable,
                s.delay
                    .map_or("-".into(), |d| format!("{} мс", d.as_millis())),
                a.last_error.map_or("-".into(), |e| format!("{e:?}"))
            )?;
        }
        Ok(())
    }

    fn events(&mut self, app: &mut ApplicationManager) -> io::Result<()> {
        for _ in 0..EVENT_CAPACITY {
            let Some((id, e)) = app.next_engine_event(Duration::ZERO)? else {
                break;
            };
            let kind = format!("{:?}", e.kind);
            let s = e.status;
            if self.json {
                let mut data = process(id, s);
                data["ms"] = json!(e.at.as_millis());
                self.send(&kind, data)?;
            } else {
                writeln!(
                    self.out,
                    "{:>7} мс · ID {id} · {kind} · {:?} · поколение {}{}{}",
                    e.at.as_millis(),
                    s.phase,
                    s.instance.generation,
                    pid(s).map_or(String::new(), |p| format!(" · PID {p}")),
                    s.delay
                        .map_or(String::new(), |d| format!(" · через {} мс", d.as_millis()))
                )?;
            }
        }
        let lost = app.engines().take_dropped();
        if lost > 0 {
            self.message("EventsLost", &format!("Пропущено событий {lost}"))?;
            self.status(app, None)?;
        }
        self.out.flush()
    }

    fn command(&mut self, app: &mut ApplicationManager, line: &str) -> io::Result<bool> {
        let words: Vec<_> = line.split_whitespace().collect();
        let result = match words.as_slice() {
            [] => return Ok(true),
            ["quit"] => return Ok(false),
            ["help"] => return self.message("Help", HELP).map(|_| true),
            ["status"] => return self.status(app, None).map(|_| true),
            ["app" | "apps" | "group" | "groups", ..] => {
                match super::management::render(app, &words) {
                    Ok((event, data, _)) if self.json => self.send(event, data)?,
                    Ok((_, _, text)) => writeln!(self.out, "{text}")?,
                    Err(e) => self.message("Error", &e)?,
                }
                return Ok(true);
            }
            ["reload"] => match app.reload() {
                Ok(report) => {
                    if self.json {
                        self.send(
                            "Reload",
                            json!({"revision":app.revision(),"changed":report.changed,
                                "routes_changed":report.routes_changed,
                                "recovery_changed":report.recovery_changed,
                                "changed_applications":report.changed_applications}),
                        )?;
                    } else {
                        self.message(
                            "Reload",
                            if report.changed {
                                "Настройки приняты. Проверьте состояние процессов."
                            } else {
                                "Без изменений"
                            },
                        )?;
                    }
                    return self.status(app, None).map(|_| true);
                }
                Err(e) => Err(e),
            },
            [cmd, id] => match id.parse::<u32>() {
                Ok(id) => match *cmd {
                    "start" => app.engines().start(id),
                    "stop" => app.engines().stop(id),
                    "restart" => app.engines().restart(id),
                    "status" => app.engines().status(id),
                    _ => Err(io::Error::other(HELP)),
                },
                _ => Err(io::Error::other("Ожидается числовой ID")),
            },
            _ => Err(io::Error::other(HELP)),
        };
        match result {
            Ok(row) => self.status(app, Some(row))?,
            Err(e) => self.message("Error", &e.to_string())?,
        }
        Ok(true)
    }
}

pub fn run(exe: &Path, out: &mut impl Write, json: bool) -> io::Result<()> {
    let mut app = ApplicationManager::local(user_store()?, exe)?;
    let mut ui = Output { out, json };
    if json {
        ui.send(
            "Local",
            json!({"revision":app.revision(),"previous_history":app.engines().previous_history()}),
        )?;
    } else {
        ui.message("Local", LOCAL)?;
        ui.message("Help", HELP)?;
    }
    ui.status(&app, None)?;
    // Blocking terminal input must not suspend event delivery. Bound both
    // command length and the number of commands buffered under backpressure.
    let (tx, rx) = mpsc::sync_channel(8);
    let input =
        thread::Builder::new()
            .name("ng-input".into())
            .spawn(move || -> io::Result<()> {
                let mut stdin = io::stdin().lock();
                loop {
                    let mut line = String::new();
                    if stdin.by_ref().take(4097).read_line(&mut line)? == 0 {
                        break;
                    }
                    if line.len() > 4096 {
                        return Err(io::Error::other("Слишком длинная команда"));
                    }
                    let quit = line.trim() == "quit";
                    if tx.send(line).is_err() || quit {
                        break;
                    }
                }
                Ok(())
            })?;
    let mut warning = None;
    loop {
        if app.engines().history_error() != warning {
            warning = app.engines().history_error();
            ui.message(
                "History",
                warning.as_deref().unwrap_or("Запись истории возобновлена"),
            )?;
        }
        ui.events(&mut app)?;
        match rx.recv_timeout(Duration::from_millis(40)) {
            Ok(line) => {
                if !ui.command(&mut app, &line)? {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
    input
        .join()
        .map_err(|_| io::Error::other("Ошибка потока ввода"))??;
    app.shutdown()?;
    let end = app.summary()?.engines;
    ui.events(&mut app)?;
    if json {
        ui.send(
            "Shutdown",
            json!({"remaining":end.resources,"timers":end.timers,"running":end.running,"revision":end.revision,
                "routes":end.routes.iter().map(route).collect::<Vec<_>>(),"history_error":end.history_error}),
        )
    } else {
        if let Some(e) = app.engines().history_error() {
            ui.message("History", &e)?;
        }
        ui.message(
            "Shutdown",
            &format!(
                "Помощники завершены. Осталось ресурсов {}, таймеров {}.",
                end.resources, end.timers
            ),
        )
    }
}
