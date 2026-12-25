//! Saved intentions, live trees and their independent evidence. All mutations
//! on a launch require the opaque key returned by prepare, never a bare PID.
mod path;
pub use path::*;
mod view;
pub use view::*;

use crate::{
    guard_backend::{DisposableGuest, GuardReports, LinuxGuard, Report},
    process_group::{
        helper, GroupError, GroupPhase, GroupSnapshot, Helpers, ManagedProcessGroup, Result,
    },
    ConfiguredSupervisor, ReloadReport,
};
use guardian::{
    adapters::Work,
    domain::{Group, Instance, ProcessId, RouteId},
    runtime::Service,
};
use guardian_config::{
    Application, ApplicationId, Config, DesiredAssignment, ObservedAssignment, Route, Selector,
    Store,
};
use std::{collections::BTreeMap, io, path::Path, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchId {
    serial: u64,
    root: ProcessId,
    reservation: Instance,
}

impl LaunchId {
    pub fn number(self) -> u64 {
        self.serial
    }
    pub fn root(self) -> ProcessId {
        self.root
    }
}

struct Entry {
    key: LaunchId,
    application: Application,
    route: Route,
    revision: u64,
    live: Option<ManagedProcessGroup>,
    path: GuardedLocalPath,
    snapshot: GroupSnapshot,
    parents: BTreeMap<ProcessId, ProcessId>,
    report: Option<Report>,
    error: Option<GroupError>,
}

struct Guest {
    boot: DisposableGuest,
    helpers: Helpers,
    service: Service,
    reports: BTreeMap<RouteId, GuardReports>,
    revision: Option<u64>,
}

impl Guest {
    fn configure(&mut self, config: &Config) -> io::Result<()> {
        if self.revision == Some(config.revision) {
            return Ok(());
        }
        self.boot
            .check()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let mut routes = BTreeMap::new();
        for route in &config.routes {
            routes.insert(route.id, route.core_id().map_err(io::Error::other)?);
        }
        let mut rules = BTreeMap::new();
        for view in config.application_views(None).map_err(io::Error::other)? {
            if let DesiredAssignment::Strict(id) =
                view.assignment(ObservedAssignment::Unknown).desired
            {
                rules.insert(view.application.id.core_app(), routes[&id]);
            }
        }
        self.service
            .configure_trees(routes.into_values().collect(), rules, |route| {
                let adapter = LinuxGuard::new(route, self.boot.clone());
                self.reports.insert(route, adapter.reports());
                Box::new(adapter)
            })
            .map_err(|e| io::Error::other(format!("Guard: {e:?}")))?;
        self.revision = Some(config.revision);
        Ok(())
    }

    fn matches(&self, app: &Application) -> bool {
        self.helpers
            .apps
            .iter()
            .position(|&a| a == app.id.core_app())
            .is_some_and(|i| {
                let Selector::Linux { path } = &app.selector;
                Path::new(path) == helper::folder(&self.boot).join(["tree_probe", "tree_leaf"][i])
            })
    }
}

pub struct ApplicationManager {
    engines: ConfiguredSupervisor,
    guest: Option<Guest>,
    entries: BTreeMap<u64, Entry>,
    next: u64,
    reload_error: Option<String>,
    launch_errors: BTreeMap<ApplicationId, GroupError>,
    closed: bool,
}

impl ApplicationManager {
    /// The foreground client supplies its own trusted engine binary.
    pub fn local(store: Store, engine: &Path) -> io::Result<Self> {
        Ok(Self {
            engines: ConfiguredSupervisor::local(store, engine)?,
            guest: None,
            entries: BTreeMap::new(),
            next: 1,
            reload_error: None,
            launch_errors: BTreeMap::new(),
            closed: false,
        })
    }

    /// The trusted fixture builder supplies both IDs independently of the
    /// selectors. Execution targets are fixed by the verified boot.
    pub fn disposable(
        store: Store,
        boot: DisposableGuest,
        probe: ApplicationId,
        leaf: ApplicationId,
    ) -> io::Result<Self> {
        let files = helper::verify_files(&boot).map_err(failure)?;
        let exe = helper::folder(&boot).join("tree_probe");
        if probe == leaf || files[0] == files[1] || std::env::current_exe()? != exe {
            return Err(failure(GroupError::Scope));
        }
        let mut manager = Self::local(store, &exe)?;
        let mut guest = Guest {
            boot,
            helpers: Helpers {
                apps: [probe.core_app(), leaf.core_app()],
                files,
            },
            service: Service::trees().map_err(|e| failure(e.into()))?,
            reports: BTreeMap::new(),
            revision: None,
        };
        let config = manager.engines.config();
        for id in [probe, leaf] {
            if !config
                .applications
                .iter()
                .any(|app| app.id == id && guest.matches(app))
            {
                return Err(failure(GroupError::Conflict));
            }
        }
        guest.configure(config)?;
        manager.guest = Some(guest);
        Ok(manager)
    }

    pub fn engines(&self) -> &ConfiguredSupervisor {
        &self.engines
    }
    pub fn revision(&self) -> u64 {
        self.engines.revision()
    }
    pub fn service_wakeups(&self) -> Option<u64> {
        Some(self.guest.as_ref()?.service.wakeups())
    }

    pub fn guard_revision(&self) -> Option<u64> {
        self.guest.as_ref()?.revision
    }
    pub fn reload_error(&self) -> Option<&str> {
        self.reload_error.as_deref()
    }

    pub fn reload(&mut self) -> io::Result<ReloadReport> {
        if self.closed {
            return Err(failure(GroupError::Cancelled));
        }
        let result = self.engines.reload_report().and_then(|report| {
            let config = self.engines.config();
            if let Some(guest) = &mut self.guest {
                guest.configure(config)?;
            }
            // Keep the last display names even if a later revision removes
            // the record. Neither the launch selector nor route ID is edited.
            for entry in self.entries.values_mut() {
                if let Some(a) = config
                    .applications
                    .iter()
                    .find(|a| a.id == entry.application.id)
                {
                    entry.application.name.clone_from(&a.name);
                }
                if let Some(r) = config.routes.iter().find(|r| r.id == entry.route.id) {
                    entry.route.name.clone_from(&r.name);
                }
            }
            Ok(report)
        });
        self.reload_error = result.as_ref().err().map(ToString::to_string);
        self.recheck_paths(None);
        result
    }

    fn admission(&self, id: ApplicationId) -> Result<(&Guest, &Application, &Route)> {
        if self.closed {
            return Err(GroupError::Cancelled);
        }
        let guest = self.guest.as_ref().ok_or(GroupError::Scope)?;
        if self.reload_error.is_some() || guest.revision != Some(self.revision()) {
            return Err(GroupError::Stale);
        }
        let config = self.engines.config();
        let app = config
            .applications
            .iter()
            .find(|a| a.id == id)
            .ok_or(GroupError::Stale)?;
        if !guest.matches(app) {
            return Err(GroupError::Conflict);
        }
        let DesiredAssignment::Strict(route) = config
            .assignment(id, ObservedAssignment::Unknown)
            .map_err(|_| GroupError::Conflict)?
            .desired
        else {
            return Err(GroupError::Cancelled);
        };
        let route = config
            .routes
            .iter()
            .find(|r| r.id == route)
            .ok_or(GroupError::Conflict)?;
        Ok((guest, app, route))
    }

    pub fn prepare(&mut self, id: ApplicationId) -> Result<LaunchId> {
        let result = self.reserve(id);
        if let Err(error) = result {
            if self
                .engines
                .config()
                .applications
                .iter()
                .any(|a| a.id == id)
            {
                self.launch_errors.insert(id, error);
            }
        } else {
            self.launch_errors.remove(&id);
        }
        result
    }

    fn reserve(&mut self, id: ApplicationId) -> Result<LaunchId> {
        let serial = self.next;
        let next = serial.checked_add(1).ok_or(GroupError::Limit)?;
        let (guest, app, route) = self.admission(id)?;
        let core = route.core_id().map_err(|_| GroupError::Conflict)?;
        let engine = self
            .engines
            .status(route.id)
            .map_err(|_| GroupError::Unknown)?
            .engine
            .status;
        let reservation = guest.service.state(core)?.instance;
        if engine.route != core
            || engine.instance.route != core
            || engine.instance.same_session(reservation)
        {
            return Err(GroupError::Conflict);
        }
        let tree = ManagedProcessGroup::reserve(
            guest.boot.clone(),
            &guest.service,
            guest.reports.get(&core).ok_or(GroupError::Unknown)?.clone(),
            core,
            id.core_app(),
            serial,
            Some(guest.helpers),
        )?;
        let snapshot = tree.status().clone();
        let Group::Tree(root) = snapshot.binding.group else {
            return Err(GroupError::Conflict);
        };
        let key = LaunchId {
            serial,
            root,
            reservation,
        };
        self.entries.insert(
            serial,
            Entry {
                key,
                application: app.clone(),
                route: route.clone(),
                revision: self.revision(),
                live: Some(tree),
                path: GuardedLocalPath::default(),
                snapshot,
                parents: BTreeMap::new(),
                report: None,
                error: None,
            },
        );
        self.next = next;
        Ok(key)
    }

    fn entry(&self, key: LaunchId) -> Result<&Entry> {
        self.entries
            .get(&key.serial)
            .filter(|e| e.key == key)
            .ok_or(GroupError::Stale)
    }

    fn check_start(&self, key: LaunchId) -> Result<()> {
        let entry = self.entry(key)?;
        let (_, app, route) = self.admission(entry.application.id)?;
        if app.selector != entry.application.selector || route.id != entry.route.id {
            return Err(GroupError::Stale);
        }
        Ok(())
    }

    fn change<T>(
        &mut self,
        key: LaunchId,
        action: impl FnOnce(&mut ManagedProcessGroup) -> Result<T>,
    ) -> Result<T> {
        let entry = self
            .entries
            .get_mut(&key.serial)
            .filter(|e| e.key == key)
            .ok_or(GroupError::Stale)?;
        let tree = entry.live.as_mut().ok_or(GroupError::WrongPhase)?;
        let result = action(tree);
        entry.snapshot = tree.status().clone();
        let s = &entry.snapshot;
        entry.report = self.guest.as_ref().and_then(|guest| {
            let status = guest
                .service
                .guard(s.instance.route, s.binding.group)
                .ok()??;
            let report = guest
                .reports
                .get(&s.instance.route)?
                .latest(s.binding.group)?;
            (report.status == Some(status) && attributed(key, s, &report)).then_some(report)
        });
        if let Err(e) = result {
            entry.error = Some(e);
        }
        let invalidate = s.cleanup_requested
            || !matches!(s.phase, GroupPhase::Running | GroupPhase::Descendants)
            || s.guard_debt
            || entry.report.is_none();
        if s.phase == GroupPhase::Cleaned {
            entry.live = None;
        }
        if invalidate && entry.path.snapshot.port.is_some() {
            self.close_path(key, Some(PathError::Cancelled));
        }
        result
    }

    pub fn register_root(&mut self, key: LaunchId) -> Result<Work> {
        let allowed = self.check_start(key);
        self.change(key, |tree| {
            allowed?;
            tree.arm()?;
            tree.status().work.ok_or(GroupError::Unknown)
        })
    }

    pub fn launch(&mut self, key: LaunchId, expected: Work) -> Result<()> {
        let allowed = self.check_start(key);
        self.change(key, |tree| {
            allowed?;
            tree.launch(expected)
        })
    }

    pub fn spawn_descendant(&mut self, key: LaunchId, parent: ProcessId) -> Result<ProcessId> {
        let child = self.change(key, |tree| tree.spawn_descendant(parent))?;
        self.entries
            .get_mut(&key.serial)
            .ok_or(GroupError::Stale)?
            .parents
            .insert(child, parent);
        Ok(child)
    }

    pub fn exec_descendant(&mut self, key: LaunchId, child: ProcessId) -> Result<()> {
        self.change(key, |tree| tree.exec_descendant(child))
    }

    pub fn refresh(&mut self, key: LaunchId) -> Result<GroupView> {
        self.change(key, ManagedProcessGroup::observe)?;
        self.recheck_path(key);
        self.group(key.number()).ok_or(GroupError::Unknown)
    }

    pub fn stop_member(&mut self, key: LaunchId, member: ProcessId) -> Result<()> {
        self.change(key, |tree| tree.stop_member(member)).map(drop)
    }

    pub fn stop(&mut self, key: LaunchId) -> Result<()> {
        self.close_path(key, None);
        self.change(key, ManagedProcessGroup::stop).map(drop)
    }

    pub fn cleanup(&mut self, key: LaunchId) -> Result<()> {
        if self.entry(key)?.live.is_none() {
            return Ok(());
        }
        self.close_path(key, None);
        self.change(key, ManagedProcessGroup::cleanup).map(drop)
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        self.closed = true;
        let keys: Vec<_> = self
            .entries
            .values()
            .filter(|e| e.live.is_some())
            .map(|e| e.key)
            .collect();
        let mut result = Ok(());
        for key in keys {
            self.close_path(key, None);
            if let Err(e) = self.change(key, ManagedProcessGroup::shutdown) {
                result = Err(failure(e));
            }
        }
        // Keep the service and owner lock available for another cleanup attempt.
        result?;
        if let Some(guest) = &mut self.guest {
            guest
                .service
                .shutdown(Duration::from_secs(4))
                .map_err(|e| failure(e.into()))?;
        }
        self.engines.shutdown()
    }
}

fn failure(error: GroupError) -> io::Error {
    io::Error::other(format!("ApplicationManager: {error:?}"))
}

impl Drop for ApplicationManager {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod tests;
