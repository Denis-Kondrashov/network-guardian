//! Read-only foreground views, shared with the disposable fixture client.
use guardian::domain::ProcessId;
use guardian_config::ApplicationId;
use guardian_linux::{
    management::{AppView, GroupView, LaunchId},
    ApplicationManager,
};
use serde_json::{json, Value};

fn numbers(keys: &[LaunchId]) -> Vec<u64> {
    keys.iter().map(|id| id.number()).collect()
}

fn process(id: ProcessId) -> Value {
    json!({"pid":id.pid,"start_ticks":id.launch,"generation":id.generation})
}

fn error(value: Option<guardian_linux::process_group::GroupError>) -> Option<String> {
    value.map(|e| format!("{e:?}"))
}

fn application(a: &AppView) -> Value {
    json!({"id":a.id,"name":a.name,"route_name":a.route_name,"revision":a.revision,
        "assignment":a.assignment, "instances":numbers(&a.instances),"pending":numbers(&a.pending),
        "cleanup_pending":a.cleanup_pending,"last_error":error(a.last_error)})
}

fn group(g: &GroupView, tree: bool) -> Value {
    let s = &g.snapshot;
    let mut data = json!({"id":g.id.number(),"application_id":g.application,"name":g.name,
        "revision":g.revision,"launch_revision":g.launch_revision,"launch_route":g.launch_route,
        "launch_route_name":g.launch_route_name,"configured_route_name":g.configured_route_name,
        "assignment":g.assignment,"generation":s.binding.generation,"route_generation":s.instance.generation,
        "root":process(g.id.root()),"root_state":format!("{:?}",g.root_state),"root_exit":s.root_exit.map(|e|e.success()),
        "started":s.started,"descendants":s.descendants(),"phase":format!("{:?}",s.phase),
        "registered":g.registered,"guard":format!("{:?}",g.guard),"guard_debt":s.guard_debt,"cleanup_pending":g.cleanup_pending,
        "last_error":error(g.last_error),"work":s.work.map(|w|w.sequence)});
    let p = g.local_path;
    data["local_path"] = json!({
        "phase":format!("{:?}",p.phase),
        "permitted":p.phase==guardian_linux::management::PathPhase::Permitted,
        "flow":p.flow.map(|id|id.get()),"port":p.port,"work":p.work.map(|w|w.sequence),
        "revision":p.revision,"engine_generation":p.engine.map(|i|i.generation),
        "engine_resource":p.engine_resource.map(|id|id.get()),
        "delivery":p.delivery.map(|d|json!({"member":process(d.member),"work":d.work.sequence,"flow":d.flow.get()})),
        "shutdown":p.shutdown,"outstanding":p.outstanding,"error":p.error.map(|e|format!("{e:?}"))
    });
    if tree {
        data["members"]=json!(s.members.as_ref().map(|members| members.iter().map(|(id,file)| {
            json!({"process":process(*id),"original_parent":g.parents.get(id).copied().map(process),"executable":file})
        }).collect::<Vec<_>>()));
    }
    data
}

pub fn render(
    app: &ApplicationManager,
    words: &[&str],
) -> Result<(&'static str, Value, String), String> {
    let revision = app.revision();
    match words {
        ["apps"] | ["app", "status", _] => {
            let apps = if let [_, _, raw] = words {
                let id = raw
                    .parse()
                    .map_err(|_| "Ожидается числовой ID приложения")?;
                vec![app
                    .application(ApplicationId(id))
                    .ok_or("Неизвестный ID приложения")?]
            } else {
                app.applications()
            };
            let mut lines = vec![format!("Ревизия {revision} · приложений {}", apps.len())];
            for a in &apps {
                lines.push(format!("#{} {} → {} · {:?} · наблюдение {:?} · состояние {:?} · группы {:?} · ожидают {:?} · долг {} · ошибка {}",
                    a.id.0,a.name,a.route_name.as_deref().unwrap_or("—"),a.assignment.desired,a.assignment.observed,
                    a.assignment.state,numbers(&a.instances),numbers(&a.pending),a.cleanup_pending,error(a.last_error).as_deref().unwrap_or("—")));
            }
            Ok((
                if words.len() == 1 {
                    "Apps"
                } else {
                    "AppStatus"
                },
                json!({"revision":revision,"applications":apps.iter().map(application).collect::<Vec<_>>()}),
                lines.join("\n"),
            ))
        }
        ["groups"] | ["group", "status" | "tree", _] => {
            let tree = words.get(1) == Some(&"tree");
            let groups = if let [_, _, raw] = words {
                vec![app
                    .group(raw.parse().map_err(|_| "Ожидается числовой ID группы")?)
                    .ok_or("Неизвестный ID группы")?]
            } else {
                app.groups()
            };
            let mut lines = vec![format!("Ревизия {revision} · групп {}", groups.len())];
            for g in &groups {
                let s = &g.snapshot;
                lines.push(format!("#{} {} · корень {} {:?} · {:?} · потомков {} · {:?} → {:?} · {:?} · Guard {:?} · долг {} · ошибка {}",
                    g.id.number(),g.name,g.id.root().pid,g.root_state,s.phase,s.descendants().map_or("Unknown".into(),|n|n.to_string()),
                    g.assignment.observed,g.assignment.desired,g.assignment.state,g.guard,g.cleanup_pending,error(g.last_error).as_deref().unwrap_or("—")));
                lines.push(format!(
                    "  Регистрация {}",
                    g.registered.map_or("Unknown", |yes| if yes {
                        "подтверждена"
                    } else {
                        "нет"
                    })
                ));
                let p = g.local_path;
                lines.push(format!(
                    "  Локальный путь {:?} · доставка {} · долг потоков {} · ошибка {}",
                    p.phase,
                    p.delivery.map_or("не подтверждена".into(), |d| format!(
                        "PID {}, Work {}",
                        d.member.pid, d.work.sequence
                    )),
                    p.outstanding,
                    p.error.map_or("—".into(), |e| format!("{e:?}"))
                ));
                if tree {
                    if let Some(members) = &s.members {
                        for (id, exe) in members {
                            let parent = g
                                .parents
                                .get(id)
                                .map_or("корень".into(), |p| format!("от PID {}", p.pid));
                            lines.push(format!(
                                "  PID {} ({parent}) · старт {} · ELF {exe:?}",
                                id.pid, id.launch
                            ));
                        }
                    } else {
                        lines.push("  Unknown".into());
                    }
                }
            }
            Ok((
                if tree {
                    "GroupTree"
                } else if words.len() == 1 {
                    "Groups"
                } else {
                    "GroupStatus"
                },
                json!({"revision":revision,"groups":groups.iter().map(|g|group(g,tree)).collect::<Vec<_>>()}),
                lines.join("\n"),
            ))
        }
        _ => {
            Err("Используйте apps, app status ID, groups, group status ID или group tree ID".into())
        }
    }
}
