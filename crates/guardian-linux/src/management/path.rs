//! A narrow broker for the verified guest. The tree never receives a TCP
//! descriptor. An operation token is a compare-and-swap key, not authority.
mod wire;
use super::*;
use crate::{
    EnginePhase, EngineSnapshot, Observation, Outcome, Ownership, Presence, RegistryError,
    ResourceId, ResourceKind, ResourceOwner, Source,
};
use guardian::{
    domain::{Error, Operation},
    guard::GuardState,
};
use wire::Channel;

pub type PathResult<T> = std::result::Result<T, PathError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    Group(GroupError),
    Registry(RegistryError),
    Engine,
    Owner,
    Stale,
    Cancelled,
    Timeout,
    WrongPhase,
    Unavailable,
    Protocol,
    Io(io::ErrorKind),
}

impl From<GroupError> for PathError {
    fn from(e: GroupError) -> Self {
        match e {
            GroupError::Cancelled | GroupError::Runtime(Error::Cancelled) => Self::Cancelled,
            GroupError::Timeout | GroupError::Runtime(Error::Timeout) => Self::Timeout,
            GroupError::Stale | GroupError::Runtime(Error::StaleEvent) => Self::Stale,
            _ => Self::Group(e),
        }
    }
}
impl From<RegistryError> for PathError {
    fn from(e: RegistryError) -> Self {
        Self::Registry(e)
    }
}
impl From<crate::guard_backend::Failure> for PathError {
    fn from(e: crate::guard_backend::Failure) -> Self {
        GroupError::Guard(e).into()
    }
}
impl From<io::Error> for PathError {
    fn from(e: io::Error) -> Self {
        use io::ErrorKind::*;
        match e.kind() {
            WouldBlock | TimedOut => Self::Timeout,
            ConnectionRefused | ConnectionReset | UnexpectedEof | BrokenPipe | NotConnected => {
                Self::Unavailable
            }
            k => Self::Io(k),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PathPhase {
    #[default]
    Unprepared,
    Prepared,
    Permitted,
    Unavailable,
    Recheck,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EngineOwner {
    instance: Instance,
    resource: ResourceId,
    pid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathToken {
    launch: LaunchId,
    app: ApplicationId,
    engine: EngineOwner,
    revision: u64,
    policy: ResourceId,
    flow: ResourceId,
    work: Work,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub member: ProcessId,
    pub work: Work,
    pub flow: ResourceId,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathSnapshot {
    pub phase: PathPhase,
    pub flow: Option<ResourceId>,
    pub port: Option<u16>,
    pub work: Option<Work>,
    pub revision: Option<u64>,
    pub engine: Option<Instance>,
    pub engine_resource: Option<ResourceId>,
    pub delivery: Option<Delivery>,
    /// Outcome of shutdown(Both) on our last descriptor, never Guard evidence.
    pub shutdown: Option<bool>,
    pub outstanding: usize,
    pub error: Option<PathError>,
}

#[derive(Default)]
pub(super) struct GuardedLocalPath {
    pub(super) snapshot: PathSnapshot,
    current: Option<PathToken>,
    channel: Option<Channel>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Prepare,
    Permit,
    Observe,
    Deliver(ProcessId),
}

impl GuardedLocalPath {
    fn accepts(&self, token: Option<PathToken>, action: Action) -> PathResult<()> {
        if self.current != token {
            return Err(PathError::Stale);
        }
        match (self.snapshot.phase, action) {
            (_, Action::Prepare) if token.is_none() => Ok(()),
            (PathPhase::Recheck, Action::Observe)
            | (PathPhase::Prepared, Action::Permit | Action::Observe)
            | (PathPhase::Permitted, Action::Observe | Action::Deliver(_))
                if token.is_some() =>
            {
                Ok(())
            }
            _ => Err(PathError::WrongPhase),
        }
    }

    pub(super) fn close(&mut self, reports: &GuardReports, cause: Option<PathError>) {
        let s = &mut self.snapshot;
        s.phase = match cause {
            None => PathPhase::Revoked,
            Some(PathError::Unavailable | PathError::Io(_) | PathError::Protocol) => {
                PathPhase::Unavailable
            }
            Some(_) => PathPhase::Recheck,
        };
        s.error = cause;
        s.delivery = None;
        s.port = None;
        if let Some(channel) = self.channel.take() {
            s.shutdown = Some(channel.close());
        }
        if let Some(t) = self.current.take() {
            let result = reports
                .inventory()
                .map_err(PathError::from)
                .and_then(|mut inv| {
                    inv.abandon_flow(t.flow, t.work)?;
                    let debt = inv
                        .for_group(Group::Tree(t.launch.root))
                        .filter(|r| r.kind == ResourceKind::Flow && r.debt)
                        .count();
                    Ok(debt)
                });
            match result {
                Ok(count) => s.outstanding = count,
                Err(e) => {
                    s.outstanding += 1;
                    s.error = Some(e);
                    s.phase = PathPhase::Recheck;
                }
            }
        }
    }

    fn committed(&mut self, t: PathToken, action: Action, port: u16) {
        let s = &mut self.snapshot;
        s.port = Some(port);
        s.error = None;
        match action {
            Action::Prepare => s.phase = PathPhase::Prepared,
            Action::Permit => s.phase = PathPhase::Permitted,
            Action::Observe if s.phase == PathPhase::Recheck => s.phase = PathPhase::Prepared,
            Action::Observe => (),
            Action::Deliver(member) => {
                s.delivery = Some(Delivery {
                    member,
                    work: t.work,
                    flow: t.flow,
                })
            }
        }
    }
}

fn engine_owner(engine: &EngineSnapshot, guard: Instance) -> PathResult<EngineOwner> {
    let s = engine.status;
    if s.route != guard.route
        || s.instance.route != s.route
        || s.instance.same_session(guard)
        || engine.runtime.instance != s.instance
        || s.instance.generation == 0
        || !s.desired_running
        || s.phase != EnginePhase::Running
    {
        return Err(PathError::Engine);
    }
    Ok(EngineOwner {
        instance: s.instance,
        resource: s.resource.ok_or(PathError::Engine)?,
        pid: s.pid.filter(|p| *p != 0).ok_or(PathError::Engine)?,
    })
}

fn verified(entry: &Entry) -> PathResult<&Report> {
    let s = &entry.snapshot;
    let r = entry.report.as_ref().ok_or(PathError::Owner)?;
    if !matches!(s.phase, GroupPhase::Running | GroupPhase::Descendants)
        || s.cleanup_requested
        || s.guard_debt
        || s.started != Some(true)
        || entry.observed() != ObservedAssignment::Route(entry.route.id)
        || r.work.operation != Operation::Inspect
        || r.debt
        || r.observed.resumed
        || r.observed.policy != Some(true)
        || r.observed.named != Some(true)
        || r.observed.loopback_only != Some(true)
        || !r.status.is_some_and(|s| {
            !s.debt && s.error.is_none() && s.evidence.state == GuardState::Confirmed
        })
    {
        return Err(PathError::Owner);
    }
    Ok(r)
}

impl PathToken {
    fn matches(self, e: &Entry, engine: EngineOwner, revision: u64, r: &Report) -> bool {
        self.launch == e.key
            && self.app == e.application.id
            && self.engine == engine
            && self.revision <= revision
            && self.policy == r.id
            && self.work.instance == r.work.instance
            && self.work.binding == r.work.binding
            && self.work.revision <= r.work.revision
            && self.work.sequence < r.work.sequence
    }
}

fn begin_flow(
    reports: &GuardReports,
    r: &Report,
    prior: Option<PathToken>,
    now: u64,
) -> PathResult<ResourceId> {
    if u128::from(now) >= r.work.deadline {
        return Err(PathError::Timeout);
    }
    let mut inv = reports.inventory()?;
    let owner = ResourceOwner::from(r.work);
    if inv.ownership(r.id, owner) != Ownership::Owned
        || !inv.get(r.id).is_some_and(|record| {
            record.kind == ResourceKind::GuardPolicy
                && record.work == Some(r.work)
                && record.policy_confirmed()
                && !record.debt
        })
    {
        return Err(PathError::Owner);
    }
    let id = if let Some(t) = prior {
        if inv.ownership(t.flow, owner) != Ownership::Owned
            || !inv.get(t.flow).is_some_and(|record| {
                record.kind == ResourceKind::Flow && record.work == Some(t.work) && !record.debt
            })
        {
            return Err(PathError::Owner);
        }
        t.flow
    } else {
        if inv
            .for_route(r.work.instance.route)
            .filter(|x| x.kind == ResourceKind::Flow)
            .count()
            >= crate::guard_backend::DEFAULT_LIMIT
        {
            return Err(RegistryError::Exhausted.into());
        }
        let id = inv.next_id()?;
        inv.register(id, ResourceKind::Flow, owner)?;
        id
    };
    inv.begin(id, r.work, now)?;
    Ok(id)
}

impl ApplicationManager {
    /// No implicit retry or automatic grant after a previous attempt.
    pub fn prepare_local(&mut self, key: LaunchId, expected: Work) -> PathResult<PathToken> {
        let entry = self.entry(key)?;
        if entry.snapshot.work != Some(expected) {
            return Err(PathError::Stale);
        }
        if entry.snapshot.started != Some(true) || entry.snapshot.cleanup_requested {
            return Err(PathError::Group(GroupError::WrongPhase));
        }
        self.path_operation(key, None, Action::Prepare)
    }
    pub fn permit_local(&mut self, t: PathToken) -> PathResult<PathToken> {
        self.path_operation(t.launch, Some(t), Action::Permit)
    }
    pub fn observe_local(&mut self, t: PathToken) -> PathResult<PathToken> {
        self.path_operation(t.launch, Some(t), Action::Observe)
    }
    pub fn deliver_local(&mut self, t: PathToken, member: ProcessId) -> PathResult<PathToken> {
        self.path_operation(t.launch, Some(t), Action::Deliver(member))
    }
    pub fn revoke_local(&mut self, t: PathToken) -> PathResult<()> {
        let entry = self.entry(t.launch)?;
        if entry.path.current != Some(t) {
            return Err(PathError::Stale);
        }
        self.close_path(t.launch, None);
        let snapshot = self.entry(t.launch)?.path.snapshot;
        if let Some(error) = snapshot.error {
            return Err(error);
        }
        if snapshot.phase != PathPhase::Revoked || snapshot.shutdown != Some(true) {
            return Err(PathError::Unavailable);
        }
        Ok(())
    }

    /// Fixed, separately measured negative control. Never a fallback on path failure.
    pub fn probe_local_drop(&mut self, key: LaunchId, member: ProcessId) -> Result<i32> {
        self.change(key, |tree| tree.direct_probe(member))
    }

    pub(super) fn close_path(&mut self, key: LaunchId, cause: Option<PathError>) {
        if let Some(e) = self.entries.get_mut(&key.serial).filter(|e| e.key == key) {
            if let Some(reports) = self
                .guest
                .as_ref()
                .and_then(|g| g.reports.get(&e.snapshot.instance.route))
            {
                if e.path.current.is_some() || cause.is_some() {
                    e.path.close(reports, cause);
                }
            }
        }
    }

    fn path_operation(
        &mut self,
        key: LaunchId,
        prior: Option<PathToken>,
        action: Action,
    ) -> PathResult<PathToken> {
        let e = self.entry(key)?;
        e.path.accepts(prior, action)?;
        if let Action::Deliver(member) = action {
            if !e
                .snapshot
                .members
                .as_ref()
                .is_some_and(|list| list.iter().any(|(id, _)| *id == member))
            {
                return Err(PathError::Owner);
            }
        }
        let result = self.perform_path(key, prior, action);
        if let Err(error) = result {
            self.close_path(key, Some(error));
        }
        result
    }

    fn perform_path(
        &mut self,
        key: LaunchId,
        prior: Option<PathToken>,
        action: Action,
    ) -> PathResult<PathToken> {
        self.check_start(key)?;
        self.change(key, ManagedProcessGroup::inspect_path)?;
        let payload = match action {
            Action::Deliver(member) => Some(self.change(key, |tree| tree.payload(member))?),
            _ => None,
        };
        let e = self.entry(key)?;
        let r = verified(e)?.clone();
        let route = e.route.id;
        let app = e.application.id;
        let revision = self.revision();
        let engine = engine_owner(
            &self
                .engines
                .inspect(route)
                .map_err(|_| PathError::Engine)?
                .engine,
            r.work.instance,
        )?;
        if prior.is_some_and(|t| {
            !t.matches(e, engine, revision, &r)
                || (t.revision != revision && action != Action::Observe)
        }) {
            return Err(PathError::Stale);
        }
        let guest = self.guest.as_ref().ok_or(PathError::Owner)?;
        let reports = guest
            .reports
            .get(&r.work.instance.route)
            .ok_or(PathError::Owner)?;
        let now = || {
            guest
                .service
                .inspection_time(r.work)
                .map_err(GroupError::from)
                .map_err(PathError::from)
        };
        let flow = begin_flow(reports, &r, prior, now()?)?;
        let token = PathToken {
            launch: key,
            app,
            engine,
            revision,
            policy: r.id,
            flow,
            work: r.work,
        };
        let path = &mut self
            .entries
            .get_mut(&key.serial)
            .ok_or(PathError::Stale)?
            .path;
        path.current = Some(token);
        let s = &mut path.snapshot;
        s.flow = Some(flow);
        s.work = Some(r.work);
        s.engine = Some(engine.instance);
        s.engine_resource = Some(engine.resource);
        s.revision = Some(revision);
        if action == Action::Prepare {
            s.shutdown = None;
            now()?;
            path.channel = Some(Channel::connect(&guest.boot)?);
        }
        let channel = path.channel.as_mut().ok_or(PathError::Unavailable)?;
        channel.check(&guest.boot)?;
        let current = || {
            let actual = self.engines.status(route).map_err(|_| PathError::Engine)?;
            if engine_owner(&actual.engine, r.work.instance)? != engine {
                return Err(PathError::Stale);
            }
            now()
        };
        current()?;
        channel.exchange(token, payload)?;
        let port = channel.check(&guest.boot)?;
        let time = current()?;
        let observation = Observation {
            work: r.work,
            id: flow,
            kind: ResourceKind::Flow,
            owner: Some(r.work.into()),
            source: Source::Readback,
            complete: true,
            presence: Presence::Present,
            guard: r.status,
        };
        if reports.inventory()?.apply(&observation, time).outcome != Outcome::Matches {
            return Err(PathError::Owner);
        }
        path.committed(token, action, port);
        Ok(token)
    }
}

impl ApplicationManager {
    /// An event may be late. Consult the current owner, never grant from an event.
    pub fn next_engine_event(
        &mut self,
        timeout: Duration,
    ) -> io::Result<Option<(u32, crate::EngineEvent)>> {
        let event = self.engines.next_event(timeout)?;
        if let Some((id, _)) = event {
            self.recheck_paths(Some(id));
        }
        Ok(event)
    }

    pub(super) fn recheck_paths(&mut self, route: Option<u32>) {
        let keys: Vec<_> = self
            .entries
            .values()
            .filter(|e| e.path.current.is_some() && route.is_none_or(|id| id == e.route.id))
            .map(|e| e.key)
            .collect();
        for key in keys {
            self.recheck_path(key);
        }
    }

    pub(super) fn recheck_path(&mut self, key: LaunchId) {
        let Ok(e) = self.entry(key) else {
            return;
        };
        let Some(token) = e.path.current else {
            return;
        };
        if self.check_start(key).is_err()
            || self
                .engines
                .status(e.route.id)
                .ok()
                .and_then(|s| engine_owner(&s.engine, e.snapshot.instance).ok())
                != Some(token.engine)
        {
            self.close_path(key, Some(PathError::Stale));
        } else if token.revision != self.revision() {
            // Preserve the neighbor's channel. A new Inspect and explicit
            // permission are required under the changed profile.
            if let Some(e) = self.entries.get_mut(&key.serial) {
                e.path.snapshot.phase = PathPhase::Recheck;
                e.path.snapshot.delivery = None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
