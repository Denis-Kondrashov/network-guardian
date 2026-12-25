use super::*;
use crate::{Outcome, SessionSummary};
use guardian::{domain::Operation, guard::GuardState};
use guardian_config::{ApplicationState, Assignment};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootState {
    Live,
    Exited,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct GroupView {
    pub id: LaunchId,
    pub application: ApplicationId,
    pub name: String,
    pub revision: u64,
    pub launch_revision: u64,
    pub launch_route: u32,
    pub launch_route_name: String,
    pub configured_route_name: Option<String>,
    pub assignment: Assignment,
    pub snapshot: GroupSnapshot,
    pub root_state: RootState,
    /// Live membership registered with Service, including surviving children.
    pub registered: Option<bool>,
    /// Original, verified parent, even after reparenting or exit.
    pub parents: BTreeMap<ProcessId, ProcessId>,
    pub guard: GuardState,
    pub local_path: PathSnapshot,
    pub report: Option<Report>,
    pub cleanup_pending: bool,
    pub last_error: Option<GroupError>,
}

#[derive(Debug, Clone)]
pub struct AppView {
    pub id: ApplicationId,
    pub name: String,
    pub revision: u64,
    pub route_name: Option<String>,
    pub assignment: Assignment,
    pub instances: Vec<LaunchId>,
    pub pending: Vec<LaunchId>,
    pub cleanup_pending: bool,
    pub last_error: Option<GroupError>,
}

pub struct ManagementSummary {
    pub engines: SessionSummary,
    pub applications: Vec<AppView>,
    pub groups: Vec<GroupView>,
    pub guard_revision: Option<u64>,
    pub unconfirmed_revision: Option<u64>,
    pub reload_error: Option<String>,
    pub transport_ready: bool,
    pub network_ready: bool,
}

pub(super) fn attributed(key: LaunchId, s: &GroupSnapshot, report: &Report) -> bool {
    let w = report.work;
    key.reservation.same_session(s.instance)
        && key.reservation.route == s.instance.route
        && (key.reservation.generation == s.instance.generation
            || key.reservation.generation == 0 && s.instance.generation == 1)
        && s.binding.group == Group::Tree(key.root)
        && s.binding.generation == key.serial
        && s.work == Some(w)
        && w.instance == s.instance
        && w.binding == Some(s.binding)
        && report.status.is_some_and(|status| {
            status.work == Some(w)
                && status.evidence.binding == s.binding
                && status.operation == w.operation
        })
}

impl Entry {
    pub(super) fn observed(&self) -> ObservedAssignment {
        let s = &self.snapshot;
        // The scan verified the lineage of each registered member. Never use
        // the intended route as evidence for an unarmed or empty reservation.
        let Some(r) = self.report.as_ref() else {
            return ObservedAssignment::Unknown;
        };
        if attributed(self.key, s, r)
            && matches!(
                s.phase,
                GroupPhase::Running | GroupPhase::Descendants | GroupPhase::CleanupPending
            )
            && s.started == Some(true)
            && s.members
                .as_ref()
                .is_some_and(|members| !members.is_empty())
            && self.route.core_id().ok() == Some(s.instance.route)
            && matches!(r.work.operation, Operation::Guard | Operation::Inspect)
            && r.failure.is_none()
            && r.outcome == Outcome::Matches
            && r.observed.verified_owner
            && r.observed.identity.is_some()
            && r.observed.identity == s.network
        {
            ObservedAssignment::Route(self.route.id)
        } else {
            ObservedAssignment::Unknown
        }
    }

    pub(super) fn view(&self, config: &Config) -> GroupView {
        let assignment = assignment(config, self.application.id, self.observed());
        let s = &self.snapshot;
        let guard = self
            .report
            .as_ref()
            .and_then(|r| r.status)
            .map_or(GuardState::Unknown, |status| status.evidence.state);
        GroupView {
            id: self.key,
            application: self.application.id,
            name: self.application.name.clone(),
            launch_revision: self.revision,
            revision: config.revision,
            launch_route: self.route.id,
            launch_route_name: self.route.name.clone(),
            configured_route_name: route_name(config, assignment),
            assignment,
            snapshot: s.clone(),
            registered: match s.phase {
                GroupPhase::Reserved | GroupPhase::Empty | GroupPhase::Cleaned => Some(false),
                GroupPhase::Starting | GroupPhase::Running | GroupPhase::Descendants
                    if self
                        .report
                        .as_ref()
                        .is_some_and(|r| attributed(self.key, s, r))
                        && s.members
                            .as_ref()
                            .is_some_and(|members| !members.is_empty()) =>
                {
                    Some(true)
                }
                _ => None,
            },
            root_state: if s.root_exit.is_some() {
                RootState::Exited
            } else if s
                .members
                .as_ref()
                .is_some_and(|m| m.iter().any(|(id, _)| *id == self.key.root))
            {
                RootState::Live
            } else {
                RootState::Unknown
            },
            parents: self.parents.clone(),
            guard,
            local_path: self.path.snapshot,
            report: self.report.clone(),
            cleanup_pending: self.path.snapshot.outstanding != 0
                || s.guard_debt
                || s.phase == GroupPhase::Empty
                || s.cleanup_requested && s.phase != GroupPhase::Cleaned,
            last_error: self.error,
        }
    }
}

fn route_name(config: &Config, assignment: Assignment) -> Option<String> {
    let route = assignment.configured?.route_id;
    config
        .routes
        .iter()
        .find(|r| r.id == route)
        .map(|r| r.name.clone())
}

fn assignment(config: &Config, id: ApplicationId, observed: ObservedAssignment) -> Assignment {
    config
        .assignment(id, observed)
        .expect("accepted config retains the application ID high-water mark")
}

impl ApplicationManager {
    /// Last accepted observation. The numeric ID is for lookup only.
    pub fn group(&self, number: u64) -> Option<GroupView> {
        self.entries
            .get(&number)
            .map(|e| e.view(self.engines.config()))
    }

    /// Includes stopped groups while cleanup or evidence is outstanding.
    pub fn groups(&self) -> Vec<GroupView> {
        self.entries
            .values()
            .map(|e| e.view(self.engines.config()))
            .collect()
    }

    pub fn running(&self) -> Vec<GroupView> {
        self.groups()
            .into_iter()
            .filter(|g| {
                g.snapshot.started == Some(true)
                    && g.snapshot.members.as_ref().is_some_and(|m| !m.is_empty())
            })
            .collect()
    }

    pub fn groups_on(&self, route: u32) -> Vec<GroupView> {
        self.running()
            .into_iter()
            .filter(|g| g.assignment.observed == ObservedAssignment::Route(route))
            .collect()
    }

    pub fn pending(&self) -> Vec<LaunchId> {
        self.groups()
            .into_iter()
            .filter(|g| g.assignment.state == ApplicationState::PendingControlledRestart)
            .map(|g| g.id)
            .collect()
    }

    pub fn application(&self, id: ApplicationId) -> Option<AppView> {
        let config = self.engines.config();
        let app = config
            .applications
            .iter()
            .find(|a| a.id == id)
            .or_else(|| {
                self.entries
                    .values()
                    .rev()
                    .find(|e| e.application.id == id)
                    .map(|e| &e.application)
            })?;
        Some(self.app_view(app, None))
    }

    fn app_view(
        &self,
        app: &Application,
        current: Option<guardian_config::ApplicationView<'_>>,
    ) -> AppView {
        let id = app.id;
        let config = self.engines.config();
        let groups: Vec<_> = self
            .entries
            .values()
            .filter(|e| e.application.id == id)
            .map(|e| e.view(config))
            .collect();
        let active: Vec<_> = groups
            .iter()
            .filter(|g| !matches!(g.snapshot.phase, GroupPhase::Cleaned | GroupPhase::Empty))
            .collect();
        let observed = active
            .first()
            .map(|g| g.assignment.observed)
            .filter(|o| active.iter().all(|g| g.assignment.observed == *o))
            .unwrap_or(ObservedAssignment::Unknown);
        let (assignment, name) = match current {
            Some(view) => (view.assignment(observed), Some(view.route.name.clone())),
            None => {
                let value = assignment(config, id, observed);
                (value, route_name(config, value))
            }
        };
        AppView {
            id,
            name: app.name.clone(),
            revision: config.revision,
            route_name: name,
            assignment,
            instances: active.iter().map(|g| g.id).collect(),
            pending: active
                .iter()
                .filter(|g| g.assignment.state == ApplicationState::PendingControlledRestart)
                .map(|g| g.id)
                .collect(),
            cleanup_pending: groups.iter().any(|g| g.cleanup_pending),
            last_error: self
                .launch_errors
                .get(&id)
                .copied()
                .or_else(|| groups.iter().rev().find_map(|g| g.last_error)),
        }
    }

    /// Saved records only. Deleted applications remain addressable by ID.
    pub fn applications(&self) -> Vec<AppView> {
        self.engines
            .config()
            .application_views(None)
            .expect("profile validated by Store")
            .into_iter()
            .map(|view| self.app_view(view.application, Some(view)))
            .collect()
    }

    pub fn summary(&self) -> io::Result<ManagementSummary> {
        Ok(ManagementSummary {
            engines: self.engines.summary()?,
            applications: self.applications(),
            groups: self.groups(),
            guard_revision: self.guard_revision(),
            unconfirmed_revision: self.engines.unconfirmed_revision(),
            reload_error: self.reload_error.clone(),
            transport_ready: false,
            network_ready: false,
        })
    }
}
