//! Single client of the product API. The observer samples CPU outside the
//! controller while it is blocked in send(), including the Engine children.
use super::{management, send, snapshot_record};
use guardian_config::{
    AppChange, ApplicationId, ApplicationState, Change, DesiredAssignment, ObservedAssignment,
    Selector, Store,
};
use guardian_linux::{
    guard_backend::DisposableGuest,
    management::LaunchId,
    process_group::{GroupError, GroupPhase},
    ApplicationManager, EnginePhase,
};
use serde_json::{json, Value};
use std::{
    fs, io,
    time::{Duration, Instant},
};

fn check<T, E: std::fmt::Debug>(result: Result<T, E>) -> io::Result<T> {
    result.map_err(|e| io::Error::other(format!("{e:?}")))
}

fn start(app: &mut ApplicationManager, id: ApplicationId) -> io::Result<LaunchId> {
    let key = check(app.prepare(id))?;
    let work = check(app.register_root(key))?;
    check(app.launch(key, work))?;
    let row = check(app.refresh(key))?;
    assert_eq!(row.assignment.state, ApplicationState::Matches);
    assert!(row.report.is_some());
    Ok(key)
}

fn emit(app: &mut ApplicationManager, step: usize, extra: Value) -> io::Result<()> {
    for g in app.running() {
        check(app.refresh(g.id))?;
    }
    let summary = app.summary()?;
    assert!(!summary.network_ready && !summary.transport_ready);
    assert_eq!(summary.guard_revision, Some(summary.engines.revision));
    let engines: Vec<_> = summary
        .engines
        .routes
        .iter()
        .map(|r| {
            assert_eq!(r.engine.status.phase, EnginePhase::Running);
            r.engine.status.pid.unwrap()
        })
        .collect();
    let snapshots: Vec<_> = summary
        .groups
        .iter()
        .map(|g| {
            let mut row = snapshot_record(&g.snapshot, g.report.clone());
            row["assignment"] = json!(g.assignment);
            row["app"] = json!(g.application);
            row["display"] = json!(g.name);
            row["route_name"] = json!(g.launch_route_name);
            row
        })
        .collect();
    let paths = extra.get("paths").is_some();
    let (_, cli, text) = check(management::render(
        app,
        if paths {
            &["groups"]
        } else if step == 0 {
            &["apps"]
        } else {
            &["group", "tree", "1"]
        },
    ))?;
    std::thread::sleep(Duration::from_millis(50));
    let before = app.service_wakeups().unwrap();
    check(send(
        json!({"case":step,"revision":app.revision(),"engines":engines,"groups":snapshots,
        "cli":cli,"text":text,"extra":extra}),
    ))?;
    if (!paths && step < 4) || (paths && step == 2) {
        check(send(
            json!({"wakeups":app.service_wakeups().unwrap()-before}),
        ))?;
    }
    Ok(())
}

pub(super) fn run(guest: DisposableGuest, paths: bool) -> io::Result<()> {
    let folder = std::env::current_exe()?.parent().unwrap().to_owned();
    let profile = folder.join("profile");
    fs::create_dir(&profile)?;
    let store = Store::new(profile.join("config"), profile.join("state"));
    assert!(check(store.init())?.1);
    for name in ["Berlin", "Boston"] {
        check(store.change(Change::Add(name)))?;
    }
    let add = |name, route, binary: &str| {
        let selector = Selector::Linux {
            path: folder.join(binary).to_str().unwrap().into(),
        };
        check(store.change(Change::Application(AppChange::Add {
            name,
            route,
            selector,
        })))?
        .application(name)
        .map(|a| a.id)
        .map_err(io::Error::other)
    };
    let probe = add("Editor", "Berlin", "tree_probe")?;
    let leaf = add("Tool", "Boston", "tree_leaf")?;
    let mut app = ApplicationManager::disposable(store.clone(), guest, probe, leaf)?;
    let end = Instant::now() + Duration::from_secs(5);
    while app.engines().summary()?.running != 2 {
        assert!(Instant::now() < end);
        app.next_engine_event(Duration::from_millis(20))?;
    }
    assert!(!app.reload()?.changed);
    if paths {
        path_trial(&mut app, probe, leaf)?;
        app.shutdown()?;
        assert_eq!(app.summary()?.engines.resources, 0);
        drop(app);
        return fs::remove_dir_all(profile);
    }
    emit(&mut app, 0, Value::Null)?;
    let begin = Instant::now();
    let main = start(&mut app, probe)?;
    emit(&mut app, 1, json!({"start_us":begin.elapsed().as_micros()}))?;
    let same = start(&mut app, probe)?;
    assert_eq!(app.groups_on(1).len(), 2);
    emit(&mut app, 2, Value::Null)?;
    let other = start(&mut app, leaf)?;
    assert_eq!(app.groups_on(2).len(), 1);
    emit(&mut app, 3, Value::Null)?;
    let child = check(app.spawn_descendant(main, main.root()))?;
    emit(&mut app, 4, Value::Null)?;
    check(app.exec_descendant(main, child))?;
    let nested = check(app.spawn_descendant(main, child))?;
    emit(&mut app, 5, Value::Null)?;
    let start_exit = Instant::now();
    check(app.stop_member(main, main.root()))?;
    emit(
        &mut app,
        6,
        json!({"root_exit_us":start_exit.elapsed().as_micros()}),
    )?;
    let edit = |change| {
        check(store.update(
            Some(store.load().map_err(io::Error::other)?.revision),
            change,
        ))
    };
    edit(Change::Application(AppChange::Rename("Editor", "Studio")))?;
    edit(Change::Rename("Berlin", "Europe"))?;
    assert!(app.reload()?.routes_changed);
    assert!(app.pending().is_empty());
    emit(&mut app, 7, Value::Null)?;
    edit(Change::Application(AppChange::SetRoute("Studio", "Boston")))?;
    assert_eq!(app.reload()?.changed_applications, [probe]);
    assert_eq!(app.pending(), [main, same]);
    assert_eq!(app.groups_on(1).len(), 2);
    let moved = check(app.refresh(main))?.assignment;
    assert_eq!(moved.desired, DesiredAssignment::Strict(2));
    assert_eq!(moved.observed, ObservedAssignment::Route(1));
    let fresh = start(&mut app, probe)?;
    assert_eq!(app.groups_on(2).len(), 2);
    let mixed = app.application(probe).unwrap().assignment;
    assert_eq!(mixed.observed, ObservedAssignment::Unknown);
    let (_, pending, _) = check(management::render(&app, &["group", "status", "1"]))?;
    edit(Change::Enable("Boston", false))?;
    app.reload()?;
    assert_eq!(app.prepare(probe), Err(GroupError::Cancelled));
    let offline = check(app.refresh(main))?.assignment;
    edit(Change::Enable("Boston", true))?;
    app.reload()?;
    edit(Change::Application(AppChange::Enable("Studio", false)))?;
    app.reload()?;
    let disabled = check(app.refresh(main))?.assignment;
    assert_eq!(disabled.desired, DesiredAssignment::RuleDisabled);
    edit(Change::Application(AppChange::Remove("Studio")))?;
    app.reload()?;
    assert_eq!(app.applications().len(), 1);
    assert_eq!(app.application(probe).unwrap().pending, [main, same, fresh]);
    assert_eq!(app.cleanup(main), Err(GroupError::Busy));
    let end = Instant::now() + Duration::from_secs(4);
    while app.engines().summary()?.running != 2 {
        assert!(Instant::now() < end);
        app.next_engine_event(Duration::from_millis(20))?;
    }
    emit(
        &mut app,
        8,
        json!({"moved":moved,"offline":offline,"disabled":disabled,"pending":pending}),
    )?;
    check(app.stop_member(main, child))?;
    let begin = Instant::now();
    check(app.stop_member(main, nested))?;
    let last_exit_us = begin.elapsed().as_micros();
    let empty = check(app.refresh(main))?;
    assert!(empty.snapshot.can_cleanup());
    check(app.cleanup(main))?;
    assert_eq!(app.running().len(), 3);
    for id in [same, other, fresh] {
        assert_eq!(check(app.refresh(id))?.snapshot.phase, GroupPhase::Running);
    }
    emit(
        &mut app,
        9,
        json!({"last_exit_us":last_exit_us,"empty":snapshot_record(&empty.snapshot,empty.report)}),
    )?;
    app.shutdown()?;
    let end = app.summary()?;
    assert_eq!(end.engines.resources, 0);
    assert_eq!(end.engines.timers, 0);
    assert!(end
        .groups
        .iter()
        .all(|g| g.snapshot.phase == GroupPhase::Cleaned && g.snapshot.guard_debt));
    drop(app);
    fs::remove_dir_all(profile)
}

fn path_trial(
    app: &mut ApplicationManager,
    probe: ApplicationId,
    leaf: ApplicationId,
) -> io::Result<()> {
    use guardian_linux::management::PathError;
    let work = |app: &ApplicationManager, k: LaunchId| {
        app.group(k.number()).unwrap().snapshot.work.unwrap()
    };
    let a = check(app.prepare(probe))?;
    let armed = check(app.register_root(a))?;
    let b = start(app, leaf)?;
    let early = app.prepare_local(a, armed).unwrap_err();
    assert_eq!(early, PathError::Group(GroupError::WrongPhase));
    emit(app, 0, json!({"paths":true,"early":format!("{early:?}")}))?;

    check(app.launch(a, armed))?;
    let da = check(app.probe_local_drop(a, a.root()))?;
    let db = check(app.probe_local_drop(b, b.root()))?;
    let begin = Instant::now();
    let prepared = check(app.prepare_local(a, work(app, a)))?;
    let prepare_us = begin.elapsed().as_micros();
    assert_eq!(
        app.deliver_local(prepared, a.root()),
        Err(PathError::WrongPhase)
    );
    emit(
        app,
        1,
        json!({"paths":true,"prepare_us":prepare_us,"direct":[da,db]}),
    )?;

    let begin = Instant::now();
    let pa = check(app.permit_local(prepared))?;
    let permit_us = begin.elapsed().as_micros();
    let pa = check(app.deliver_local(pa, a.root()))?;
    assert_eq!(app.revoke_local(prepared), Err(PathError::Stale));
    assert_eq!(app.deliver_local(pa, b.root()), Err(PathError::Owner));
    let pb = check(app.prepare_local(b, work(app, b)))?;
    let pb = check(app.permit_local(pb))?;
    let pb = check(app.deliver_local(pb, b.root()))?;
    emit(app, 2, json!({"paths":true,"permit_us":permit_us}))?;

    let child = check(app.spawn_descendant(a, a.root()))?;
    check(app.exec_descendant(a, child))?;
    check(app.stop_member(a, a.root()))?;
    let pa = check(app.deliver_local(pa, child))?;
    emit(app, 3, json!({"paths":true}))?;

    // The observer has closed only A's accepted connection.
    let begin = Instant::now();
    let loss = app.observe_local(pa).unwrap_err();
    let detect_us = begin.elapsed().as_micros();
    assert_eq!(app.deliver_local(pa, child), Err(PathError::Stale));
    let da = check(app.probe_local_drop(a, child))?;
    let pb = check(app.deliver_local(pb, b.root()))?;
    emit(
        app,
        4,
        json!({"paths":true,"loss":format!("{loss:?}"),"direct":[da],"detect_us":detect_us}),
    )?;

    let next = check(app.prepare_local(a, work(app, a)))?;
    assert_eq!(app.revoke_local(pa), Err(PathError::Stale));
    let next = check(app.permit_local(next))?;
    let next = check(app.deliver_local(next, child))?;
    emit(app, 5, json!({"paths":true}))?;

    let begin = Instant::now();
    check(app.revoke_local(next))?;
    let revoke_us = begin.elapsed().as_micros();
    assert_eq!(app.deliver_local(next, child), Err(PathError::Stale));
    let da = check(app.probe_local_drop(a, child))?;
    let pb = check(app.deliver_local(pb, b.root()))?;
    emit(
        app,
        6,
        json!({"paths":true,"direct":[da],"revoke_us":revoke_us}),
    )?;

    check(app.stop(a))?;
    check(app.cleanup(a))?;
    let pb = check(app.observe_local(pb))?;
    emit(app, 7, json!({"paths":true}))?;
    let pb = check(app.deliver_local(pb, b.root()))?;
    emit(app, 8, json!({"paths":true}))?;
    check(app.revoke_local(pb))?;
    check(app.stop(b))?;
    check(app.cleanup(b))?;
    emit(app, 9, json!({"paths":true}))
}
