use guardian::domain::Protection;
use guardian::runtime::{Recovery, Transport};
use guardian_config::{Change::*, RecoveryOption, Store};
use guardian_linux::{ConfiguredSupervisor, EnginePhase, EngineStatus, EVENT_CAPACITY};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

const EXE: &str = env!("CARGO_BIN_EXE_ng-linux");

struct Fixture(PathBuf, Store);
impl Fixture {
    fn new(names: &[&str]) -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "ng-configured-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let store = Store::new(root.join("config"), root.join("state"));
        store.init().unwrap();
        for name in names {
            store.change(Add(name)).unwrap();
        }
        Self(root, store)
    }
    fn app(&self) -> ConfiguredSupervisor {
        ConfiguredSupervisor::local(self.1.clone(), Path::new(EXE)).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn wait(mut check: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(Instant::now() < end, "timeout");
        thread::sleep(Duration::from_millis(5));
    }
}
fn phase(app: &ConfiguredSupervisor, id: u32, phase: EnginePhase) -> EngineStatus {
    wait(|| app.status(id).unwrap().engine.status.phase == phase);
    app.status(id).unwrap().engine.status
}

#[test]
fn dynamic_routes_and_reordering_preserve_independent_instances() {
    let f = Fixture::new(&["a", "b", "c", "d"]);
    f.1.change(Enable("c", false)).unwrap();
    let mut app = f.app();
    let a = phase(&app, 1, EnginePhase::Running);
    let b = phase(&app, 2, EnginePhase::Running);
    assert_eq!(app.status(3).unwrap().engine.status.stats.starts, 0);
    assert!(app.start(3).is_err());
    f.1.change(Rename("a", "Европа")).unwrap();
    f.1.change(Enable("c", true)).unwrap();
    f.1.change(Recovery("b", RecoveryOption::AutoRestart(false)))
        .unwrap();
    let mut config = f.1.change(Add("e")).unwrap();
    config.routes.reverse();
    fs::write(f.1.config_path(), config.to_toml().unwrap()).unwrap();
    assert!(app.reload().unwrap());
    assert!(!app.reload().unwrap());
    phase(&app, 3, EnginePhase::Running);
    let e = phase(&app, 5, EnginePhase::Running);
    assert_eq!(app.status(1).unwrap().route.name, "Европа");
    assert_eq!(app.status(1).unwrap().engine.status.instance, a.instance);
    let row = app.status(2).unwrap();
    assert_eq!(row.engine.status.pid, b.pid);
    assert!(!row.engine.status.auto_restart);
    assert_eq!(row.engine.runtime.transport, Transport::Off);
    assert_eq!(row.engine.runtime.protection, Protection::Unknown);
    assert!(row.engine.runtime.valid_until.is_none());
    f.1.change(Enable("e", false)).unwrap();
    f.1.change(Remove("e")).unwrap();
    assert!(app.reload().unwrap());
    assert!(app.status(5).is_err());
    assert!(!Path::new(&format!("/proc/{}", e.pid.unwrap())).exists());
    assert_eq!(app.status(1).unwrap().engine.status.pid, a.pid);
    assert_eq!(app.status(2).unwrap().engine.status.instance, b.instance);
    assert_eq!(app.summary().unwrap().running, 4);
}

#[test]
fn manual_stop_survives_noop_rename_and_policy_edits() {
    let f = Fixture::new(&["a"]);
    let mut app = f.app();
    let first = phase(&app, 1, EnginePhase::Running);
    app.stop(1).unwrap();
    phase(&app, 1, EnginePhase::Stopped);
    assert!(!app.reload().unwrap());
    f.1.change(Rename("a", "aa")).unwrap();
    f.1.change(Recovery("aa", RecoveryOption::Stable(1)))
        .unwrap();
    app.reload().unwrap();
    let current = app.status(1).unwrap().engine;
    assert_eq!(current.runtime.recovery, Recovery::Idle);
    assert!(!current.status.desired_running);
    assert_eq!(current.status.stats.starts, 1);
    app.start(1).unwrap();
    wait(|| app.status(1).unwrap().engine.status.stable);
    let next = app.status(1).unwrap().engine.status;
    assert_ne!(first.instance, next.instance);
    f.1.change(Recovery("aa", RecoveryOption::Stable(300)))
        .unwrap();
    app.reload().unwrap();
    let current = app.status(1).unwrap().engine.status;
    assert!(!current.stable);
    assert_eq!(current.pid, next.pid);
}

#[test]
fn conflicting_stale_and_broken_revisions_cannot_replace_running_plan() {
    let f = Fixture::new(&["a"]);
    let mut app = f.app();
    let before = phase(&app, 1, EnginePhase::Running);
    let orig = f.1.load().unwrap();
    for revision in [orig.revision - 1, orig.revision] {
        let mut bad = orig.clone();
        bad.revision = revision;
        bad.routes[0].enabled = false;
        fs::write(f.1.config_path(), bad.to_toml().unwrap()).unwrap();
        assert!(app.reload().is_err());
    }
    fs::write(f.1.config_path(), "invalid").unwrap();
    assert!(app.reload().is_err());
    assert_eq!(app.revision(), orig.revision);
    assert_eq!(app.status(1).unwrap().engine.status.pid, before.pid);
    app.stop(1).unwrap();
    phase(&app, 1, EnginePhase::Stopped);
}

#[test]
fn exclusive_owner_does_not_block_edits_and_next_session_starts_fresh() {
    let f = Fixture::new(&[]);
    let mut app = f.app();
    assert!(app.routes().unwrap().is_empty());
    assert!(ConfiguredSupervisor::local(f.1.clone(), Path::new(EXE)).is_err());
    f.1.change(Add("one")).unwrap();
    app.reload().unwrap();
    let before = phase(&app, 1, EnginePhase::Running);
    app.shutdown().unwrap();
    let h = f.1.history().unwrap().unwrap();
    assert_eq!(h.routes[0].exits, 1);
    assert_eq!(h.routes[0].generation, before.instance.generation);
    let app = f.app();
    assert_eq!(app.previous_history(), Some(&h));
    let fresh = phase(&app, 1, EnginePhase::Running);
    assert!(!before.instance.same_session(fresh.instance));
    assert_eq!(fresh.stats.exits, 0);
}

#[test]
fn blocked_history_cannot_block_control_and_coalesces_latest_counters() {
    let f = Fixture::new(&["a"]);
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(f.1.config_path().with_file_name("store.lock"))
        .unwrap();
    lock.lock().unwrap();
    let mut app = f.app();
    phase(&app, 1, EnginePhase::Running);
    for n in 1..=3 {
        app.restart(1).unwrap();
        let row = phase(&app, 1, EnginePhase::Running);
        assert_eq!(row.stats.exits, n);
    }
    app.stop(1).unwrap();
    phase(&app, 1, EnginePhase::Stopped);
    assert!(f.1.history().unwrap().unwrap().routes.is_empty());
    drop(lock);
    app.shutdown().unwrap();
    let h = f.1.history().unwrap().unwrap();
    assert_eq!(h.routes[0].exits, 4);
    assert_eq!(h.routes.len(), 1);
}

#[test]
fn corrupted_history_survives_shutdown_and_missing_history_can_be_created() {
    let f = Fixture::new(&["a"]);
    fs::write(f.1.state_path(), "broken").unwrap();
    {
        let app = f.app();
        assert!(app.history_error().is_some());
        phase(&app, 1, EnginePhase::Running);
        app.stop(1).unwrap();
        phase(&app, 1, EnginePhase::Stopped);
    }
    assert_eq!(fs::read(f.1.state_path()).unwrap(), b"broken");
    fs::remove_file(f.1.state_path()).unwrap();
    let mut app = f.app();
    phase(&app, 1, EnginePhase::Running);
    app.shutdown().unwrap();
    assert_eq!(f.1.history().unwrap().unwrap().routes[0].exits, 1);
}

#[test]
fn concurrent_config_edit_rejects_history_until_reload() {
    let f = Fixture::new(&["a"]);
    let mut app = f.app();
    phase(&app, 1, EnginePhase::Running);
    let new = f.1.change(Rename("a", "b")).unwrap();
    app.stop(1).unwrap();
    phase(&app, 1, EnginePhase::Stopped);
    wait(|| app.history_error().is_some());
    app.reload().unwrap();
    app.shutdown().unwrap();
    assert!(app.history_error().is_none());
    let h = f.1.history().unwrap().unwrap();
    assert_eq!(h.config_revision, new.revision);
    assert_eq!(h.routes[0].exits, 1);
}

#[test]
fn lost_events_do_not_change_history_or_snapshot() {
    let f = Fixture::new(&["a"]);
    let mut app = f.app();
    phase(&app, 1, EnginePhase::Running);
    for _ in 0..=EVENT_CAPACITY {
        app.inspect(1).unwrap();
    }
    assert!(app.take_dropped() > 0);
    let status = app.summary().unwrap().routes[0].engine.status;
    assert_eq!(status.stats.starts, 1);
    assert_eq!(status.stats.exits, 0);
    app.shutdown().unwrap();
    assert_eq!(
        f.1.history().unwrap().unwrap().routes[0].exits,
        status.stats.starts
    );
}

#[test]
fn application_changes_keep_engines_and_manual_stop_and_report_diffs() {
    use guardian_config::{AppChange, ApplicationId, Selector};
    let f = Fixture::new(&["Germany", "USA", "France"]);
    let mut app = f.app();
    let live = [1, 2].map(|id| phase(&app, id, EnginePhase::Running));
    phase(&app, 3, EnginePhase::Running);
    app.stop(3).unwrap();
    phase(&app, 3, EnginePhase::Stopped);
    for edit in [
        AppChange::Add {
            name: "Git",
            route: "Germany",
            selector: Selector::Linux {
                path: "/missing/git".into(),
            },
        },
        AppChange::Rename("Git", "Git2"),
        AppChange::SetRoute("Git2", "USA"),
        AppChange::Enable("Git2", false),
        AppChange::Enable("Git2", true),
        AppChange::Remove("Git2"),
    ] {
        let new = f.1.change(Application(edit)).unwrap();
        let report = app.reload_report().unwrap();
        assert!(report.changed && !report.routes_changed && !report.recovery_changed);
        assert_eq!(report.changed_applications, [ApplicationId(1)]);
        assert_eq!(app.revision(), new.revision);
        for (id, was) in [1, 2].into_iter().zip(live) {
            let now = app.status(id).unwrap().engine.status;
            assert_eq!(
                (now.instance, now.pid, now.stats.starts, now.groups),
                (was.instance, was.pid, 1, 0)
            );
        }
        let stopped = app.status(3).unwrap().engine.status;
        assert_eq!(stopped.phase, EnginePhase::Stopped);
        assert!(!stopped.desired_running);
        assert_eq!(stopped.stats.starts, 1);
    }
    let c =
        f.1.change(Recovery("USA", RecoveryOption::Stable(81)))
            .unwrap();
    let report = app.reload_report().unwrap();
    assert!(
        report.recovery_changed && !report.routes_changed && report.changed_applications.is_empty()
    );
    let mut stale = c.clone();
    stale.next_app_id = 1;
    stale.revision += 1;
    fs::write(f.1.config_path(), stale.to_toml().unwrap()).unwrap();
    assert!(app.reload().is_err());
    fs::write(f.1.config_path(), c.to_toml().unwrap()).unwrap();
    f.1.change(Add("Netherlands")).unwrap();
    let report = app.reload_report().unwrap();
    assert!(
        report.routes_changed && !report.recovery_changed && report.changed_applications.is_empty()
    );
    assert_eq!(app.status(1).unwrap().engine.status.pid, live[0].pid);
}

#[test]
fn local_manager_loads_real_intent_but_never_executes_a_selector() {
    use guardian_config::{
        AppChange, ApplicationId, ApplicationState, DesiredAssignment, ObservedAssignment, Selector,
    };
    use guardian_linux::{process_group::GroupError, ApplicationManager};
    let f = Fixture::new(&["one", "two"]);
    let id = ApplicationId(1);
    let mut m = ApplicationManager::local(f.1.clone(), Path::new(EXE)).unwrap();
    let first = phase(m.engines(), 1, EnginePhase::Running);
    assert!(m.applications().is_empty());
    f.1.change(Application(AppChange::Add {
        name: "Editor",
        route: "one",
        selector: Selector::Linux {
            path: "/run/ngtree-test/tree_probe".into(),
        },
    }))
    .unwrap();
    assert_eq!(m.reload().unwrap().changed_applications, [id]);
    assert_eq!(m.prepare(id), Err(GroupError::Scope));
    let row = m.application(id).unwrap();
    assert_eq!(row.last_error, Some(GroupError::Scope));
    assert_eq!(row.assignment.observed, ObservedAssignment::Unknown);
    assert_eq!(row.assignment.state, ApplicationState::Unknown);
    assert!(m.running().is_empty() && m.pending().is_empty());
    f.1.change(Application(AppChange::Rename("Editor", "Studio")))
        .unwrap();
    f.1.change(Rename("one", "Europe")).unwrap();
    m.reload().unwrap();
    let renamed = m.application(id).unwrap();
    assert_eq!(renamed.name, "Studio");
    assert_eq!(renamed.route_name.as_deref(), Some("Europe"));
    assert_eq!(m.engines().status(1).unwrap().engine.status.pid, first.pid);
    f.1.change(Application(AppChange::SetRoute("Studio", "two")))
        .unwrap();
    f.1.change(Enable("two", false)).unwrap();
    m.reload().unwrap();
    assert_eq!(
        m.application(id).unwrap().assignment.desired,
        DesiredAssignment::RouteDisabled(2)
    );
    f.1.change(Enable("two", true)).unwrap();
    m.reload().unwrap();
    assert_eq!(
        m.application(id).unwrap().assignment.desired,
        DesiredAssignment::Strict(2)
    );
    assert!(!m.reload().unwrap().changed);
    f.1.change(Application(AppChange::Remove("Studio")))
        .unwrap();
    m.reload().unwrap();
    assert!(m.application(id).is_none());
    m.shutdown().unwrap();
    assert_eq!(m.prepare(id), Err(GroupError::Cancelled));
    let summary = m.summary().unwrap();
    assert!(!summary.transport_ready && !summary.network_ready && summary.guard_revision.is_none());
    assert_eq!(summary.engines.resources, 0);
}

#[test]
fn failed_reload_preserves_accepted_revision_and_is_diagnosable() {
    let f = Fixture::new(&["one"]);
    let mut app = guardian_linux::ApplicationManager::local(f.1.clone(), Path::new(EXE)).unwrap();
    let old = f.1.load().unwrap();
    let current = f.1.change(Rename("one", "new")).unwrap();
    app.reload().unwrap();
    let pid = phase(app.engines(), 1, EnginePhase::Running).pid;
    for invalid in ["[".to_string(), old.to_toml().unwrap()] {
        fs::write(f.1.config_path(), invalid).unwrap();
        assert!(app.reload().is_err());
        let s = app.summary().unwrap();
        assert!(s.reload_error.is_some());
        assert_eq!(s.engines.revision, current.revision);
        assert_eq!(s.engines.routes[0].engine.status.pid, pid);
    }
    fs::write(f.1.config_path(), current.to_toml().unwrap()).unwrap();
    assert!(!app.reload().unwrap().changed);
    assert!(app.reload_error().is_none());
}
