//! Application lifecycle for the explicit, process-only foreground mode.
use crate::{
    history::HistoryWriter, supervisor::Plan, EngineCommand, EngineEvent, EnginePhase,
    EngineSnapshot, EngineSupervisor,
};
use guardian::domain::{Error, Instance};
use guardian_config::{Config, History, Route, Store};
use std::{
    collections::BTreeMap, fs::File, io, path::Path, process::Command, sync::Arc, time::Duration,
};

pub struct RouteStatus {
    pub route: Route,
    pub engine: EngineSnapshot,
}

pub struct SessionSummary {
    pub revision: u64,
    pub routes: Vec<RouteStatus>,
    pub running: usize,
    pub resources: usize,
    pub timers: usize,
    pub history_error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReloadReport {
    pub changed: bool,
    pub routes_changed: bool,
    pub recovery_changed: bool,
    pub changed_applications: Vec<guardian_config::ApplicationId>,
}

impl ReloadReport {
    fn between(old: &Config, next: &Config) -> Self {
        let previous: BTreeMap<_, _> = old.routes.iter().map(|r| (r.id, r)).collect();
        let mut routes_changed = old.routes.len() != next.routes.len();
        let mut recovery_changed = false;
        for route in &next.routes {
            if let Some(before) = previous.get(&route.id) {
                routes_changed |= before.name != route.name
                    || before.enabled != route.enabled
                    || before.server_id != route.server_id;
                recovery_changed |= before.recovery != route.recovery;
            } else {
                routes_changed = true;
            }
        }
        let changed_applications = old
            .rule_diff(next)
            .iter()
            .filter_map(|d| d.before.or(d.after).map(|a| a.id))
            .collect();
        Self {
            changed: old != next,
            routes_changed,
            recovery_changed,
            changed_applications,
        }
    }
}

pub struct ConfiguredSupervisor {
    supervisor: EngineSupervisor,
    writer: HistoryWriter,
    owner: Option<File>,
    store: Store,
    config: Config,
    plan: Arc<Plan>,
    unconfirmed: Option<(Config, Arc<Plan>)>,
}

fn failure(e: Error) -> io::Error {
    io::Error::other(format!("Supervisor: {e:?}"))
}

fn prepare(config: &Config) -> io::Result<Arc<Plan>> {
    let mut routes = BTreeMap::new();
    for route in &config.routes {
        routes.insert(
            route.core_id().map_err(io::Error::other)?,
            (route.id, route.engine_policy().map_err(io::Error::other)?),
        );
    }
    Ok(Arc::new(Plan {
        revision: config.revision,
        routes,
    }))
}

impl ConfiguredSupervisor {
    /// The application supplies its trusted ng-linux executable. Neither the
    /// executable nor its arguments are read from the profile or stdin.
    pub fn local(store: Store, ng_linux: &Path) -> io::Result<Self> {
        let exe = ng_linux.to_owned();
        Self::open(store, move |_| {
            let mut cmd = Command::new(&exe);
            cmd.arg("__engine");
            cmd
        })
    }

    fn open(
        store: Store,
        factory: impl Fn(Instance) -> Command + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let owner = store.supervisor_lock().map_err(io::Error::other)?;
        let config = store.load().map_err(io::Error::other)?;
        let plan = prepare(&config)?;
        let (mut writer, sink) = HistoryWriter::start(store.clone())?;
        let supervisor = EngineSupervisor::local(sink, factory).map_err(|e| {
            let _ = writer.finish();
            failure(e)
        })?;
        let app = Self {
            supervisor,
            writer,
            store,
            config,
            plan,
            unconfirmed: None,
            owner: Some(owner),
        };
        app.supervisor.apply(app.plan.clone()).map_err(failure)?;
        Ok(app)
    }

    pub(crate) fn config(&self) -> &Config {
        &self.config
    }

    pub fn unconfirmed_revision(&self) -> Option<u64> {
        self.unconfirmed.as_ref().map(|(c, _)| c.revision)
    }

    pub fn revision(&self) -> u64 {
        self.config.revision
    }

    pub fn previous_history(&self) -> Option<&History> {
        self.writer.previous.as_ref()
    }
    pub fn history_error(&self) -> Option<String> {
        self.writer.error()
    }

    /// Acknowledges the plan and its transitions, never process readiness.
    pub fn reload(&mut self) -> io::Result<bool> {
        Ok(self.reload_report()?.changed)
    }

    pub fn reload_report(&mut self) -> io::Result<ReloadReport> {
        let candidate = self.store.load().map_err(io::Error::other)?;
        if candidate == self.config && self.unconfirmed.is_none() {
            return Ok(ReloadReport::default());
        }
        let newest = self.unconfirmed.as_ref().map_or(&self.config, |(c, _)| c);
        if candidate.revision < newest.revision
            || (candidate.revision == newest.revision && candidate != *newest)
            || candidate.next_id < newest.next_id
            || candidate.next_app_id < newest.next_app_id
        {
            return Err(io::Error::other(
                "Устаревшая или конфликтующая ревизия профиля",
            ));
        }
        let report = ReloadReport::between(&self.config, &candidate);
        // Publish the revision for history even when all engine policies match.
        let plan = match &self.unconfirmed {
            Some((pending, plan)) if *pending == candidate => plan.clone(),
            _ => prepare(&candidate)?,
        };
        if let Err(e) = self.supervisor.apply(plan.clone()) {
            self.unconfirmed = Some((candidate, plan));
            return Err(io::Error::other(format!(
                "Применение не подтверждено ({e:?}). Проверьте status"
            )));
        }
        self.unconfirmed = None;
        self.plan = plan;
        self.config = candidate;
        Ok(report)
    }

    fn route(&self, id: u32) -> io::Result<&Route> {
        self.config
            .routes
            .iter()
            .find(|r| r.id == id)
            .ok_or_else(|| io::Error::other("Неизвестный ID маршрута"))
    }

    fn read(&self, route: &Route) -> io::Result<RouteStatus> {
        let engine = self
            .supervisor
            .snapshot(route.core_id().map_err(io::Error::other)?)
            .map_err(failure)?;
        Ok(RouteStatus {
            route: route.clone(),
            engine,
        })
    }

    pub fn status(&self, id: u32) -> io::Result<RouteStatus> {
        self.read(self.route(id)?)
    }
    pub fn routes(&self) -> io::Result<Vec<RouteStatus>> {
        let mut snapshots = self.supervisor.snapshots().map_err(failure)?;
        if let Some((candidate, _)) = &self.unconfirmed {
            // Some slots may already have been removed or added. Expose
            // actual processes, retaining last acknowledged labels where possible.
            let mut rows = Vec::new();
            for r in self.config.routes.iter().chain(&candidate.routes) {
                if let Some(engine) = snapshots.remove(&r.core_id().map_err(io::Error::other)?) {
                    rows.push(RouteStatus {
                        route: r.clone(),
                        engine,
                    });
                }
            }
            return Ok(rows);
        }
        self.config
            .routes
            .iter()
            .map(|r| {
                let engine = snapshots
                    .remove(&r.core_id().map_err(io::Error::other)?)
                    .ok_or_else(|| failure(Error::UnknownRoute))?;
                Ok(RouteStatus {
                    route: r.clone(),
                    engine,
                })
            })
            .collect()
    }
    pub fn summary(&self) -> io::Result<SessionSummary> {
        let routes = self.routes()?;
        let running = routes
            .iter()
            .filter(|r| r.engine.status.phase == EnginePhase::Running)
            .count();
        let resources = routes
            .iter()
            .filter(|r| r.engine.status.resource.is_some())
            .count();
        let timers = routes
            .iter()
            .filter(|r| r.engine.status.delay.is_some())
            .count();
        Ok(SessionSummary {
            timers,
            revision: self.revision(),
            routes,
            running,
            resources,
            history_error: self.history_error(),
        })
    }

    fn command(&self, id: u32, cmd: EngineCommand) -> io::Result<RouteStatus> {
        let route = self.route(id)?;
        if !route.enabled && !matches!(cmd, EngineCommand::Stop) {
            return Err(io::Error::other("Маршрут отключён в конфигурации"));
        }
        let engine = self
            .supervisor
            .command(route.core_id().map_err(io::Error::other)?, cmd)
            .map_err(failure)?;
        Ok(RouteStatus {
            route: route.clone(),
            engine,
        })
    }
    pub fn inspect(&self, id: u32) -> io::Result<RouteStatus> {
        self.command(id, EngineCommand::Inspect)
    }
    pub fn start(&self, id: u32) -> io::Result<RouteStatus> {
        self.command(id, EngineCommand::Start)
    }
    pub fn stop(&self, id: u32) -> io::Result<RouteStatus> {
        self.command(id, EngineCommand::Stop)
    }
    pub fn restart(&self, id: u32) -> io::Result<RouteStatus> {
        self.command(id, EngineCommand::Restart)
    }

    pub fn take_dropped(&self) -> u64 {
        self.supervisor.take_dropped()
    }
    pub fn next_event(&self, timeout: Duration) -> io::Result<Option<(u32, EngineEvent)>> {
        let mut wait = timeout;
        while let Some(event) = self.supervisor.next_event(wait).map_err(failure)? {
            if let Some(&(id, _)) = self.plan.routes.get(&event.status.route) {
                return Ok(Some((id, event)));
            }
            wait = Duration::ZERO;
        }
        Ok(None)
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        let stopped = self.supervisor.shutdown();
        let flushed = self.writer.finish();
        // A concurrent spawn may still hold a duplicate of the open file
        // description until exec. Do not wait for its last close to unlock.
        let released = self.owner.take().map(|file| file.unlock()).transpose();
        stopped.map_err(failure)?;
        released?;
        flushed
    }
}
impl Drop for ConfiguredSupervisor {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_config::{Change, RecoveryOption};
    use std::{fs, time::Instant};

    #[test]
    fn reload_reschedules_one_real_exit_and_cancels_another() {
        let root = std::env::temp_dir().join(format!("ng-retry-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let store = Store::new(root.join("c"), root.join("s"));
        store.init().unwrap();
        for name in ["one", "two"] {
            store.change(Change::Add(name)).unwrap();
            store
                .change(Change::Recovery(name, RecoveryOption::Initial(40)))
                .unwrap();
        }
        // Only the test binary exits immediately. The foreground CLI has
        // no command to inject an exit or substitute a user executable.
        let mut app = ConfiguredSupervisor::open(store.clone(), |_| {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.arg("--list");
            command
        })
        .unwrap();
        let wait = |app: &ConfiguredSupervisor, id: u32, count| {
            let end = Instant::now() + Duration::from_secs(5);
            loop {
                let s = app.status(id).unwrap().engine.status;
                if s.phase == EnginePhase::Waiting && s.stats.exits == count {
                    return s;
                }
                assert!(Instant::now() < end, "{s:?}");
                app.next_event(Duration::from_millis(30)).unwrap();
            }
        };
        wait(&app, 1, 1);
        wait(&app, 2, 1);
        store
            .change(Change::Recovery("one", RecoveryOption::Initial(1)))
            .unwrap();
        store.change(Change::Enable("two", false)).unwrap();
        app.reload().unwrap();
        assert!(app.status(1).unwrap().engine.status.delay.unwrap() <= Duration::from_secs(1));
        let replacement = wait(&app, 1, 2);
        assert_eq!(replacement.stats.starts, 2);
        assert!(replacement.delay.unwrap() <= Duration::from_secs(2));
        let off = app.status(2).unwrap().engine.status;
        assert_eq!(off.phase, EnginePhase::Stopped);
        assert_eq!(off.stats.starts, 1);
        assert!(off.delay.is_none());
        store
            .change(Change::Recovery("one", RecoveryOption::AutoRestart(false)))
            .unwrap();
        app.reload().unwrap();
        assert_eq!(app.summary().unwrap().timers, 0);
        app.shutdown().unwrap();
        assert_eq!(app.summary().unwrap().resources, 0);
        assert_eq!(store.history().unwrap().unwrap().routes[0].exits, 2);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;
    #[test]
    fn shutdown_releases_lock_even_when_descriptor_close_is_delayed() {
        let root = std::env::temp_dir().join(format!("ng-lease-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let store = Store::new(root.join("c"), root.join("s"));
        store.init().unwrap();
        let mut app =
            ConfiguredSupervisor::local(store.clone(), Path::new("/proc/self/exe")).unwrap();
        let duplicate = app.owner.as_ref().unwrap().try_clone().unwrap();
        assert!(store.supervisor_lock().is_err());
        app.shutdown().unwrap();
        let next = store.supervisor_lock();
        drop(duplicate);
        std::fs::remove_dir_all(root).unwrap();
        assert!(next.is_ok());
    }
}

#[cfg(test)]
mod reconcile_tests {
    use super::*;
    use guardian_config::Change;
    use std::fs;

    #[test]
    fn lost_plan_ack_can_only_be_recovered_with_the_identical_candidate() {
        let root = std::env::temp_dir().join(format!("ng-lost-ack-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let store = Store::new(root.join("config"), root.join("state"));
        let (initial, _) = store.init().unwrap();
        let mut app =
            ConfiguredSupervisor::local(store.clone(), Path::new("/proc/self/exe")).unwrap();
        store.change(Change::Add("one")).unwrap();
        let candidate = store.change(Change::Enable("one", false)).unwrap();
        let plan = prepare(&candidate).unwrap();
        // The dispatcher committed the plan but its caller missed the response.
        app.supervisor.apply(plan.clone()).unwrap();
        app.unconfirmed = Some((candidate.clone(), plan));
        assert_eq!(app.revision(), initial.revision);
        assert_eq!(app.unconfirmed_revision(), Some(candidate.revision));
        assert_eq!(app.summary().unwrap().routes.len(), 1);
        let mut conflict = candidate.clone();
        conflict.routes[0].name = "different".into();
        for bad in [initial, conflict] {
            fs::write(store.config_path(), bad.to_toml().unwrap()).unwrap();
            assert!(app.reload().is_err());
        }
        assert_eq!(
            app.supervisor.apply(prepare(&candidate).unwrap()),
            Err(Error::StaleVersion)
        );
        fs::write(store.config_path(), candidate.to_toml().unwrap()).unwrap();
        assert!(app.reload().unwrap());
        assert_eq!(app.revision(), candidate.revision);
        assert_eq!(app.unconfirmed_revision(), None);
        assert!(!app.reload().unwrap());
        app.shutdown().unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
