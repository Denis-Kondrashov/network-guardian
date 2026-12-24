//! One coordinator owns the virtual clock and serializes commands and observations.
mod guards;
mod route;
mod service;
use crate::adapters::{Inventory, Model, ModelEngine, ModelNetwork, Work};
use crate::domain::*;
use crate::guard::{Binding, GuardEvidence, GuardState};
use crate::policy::{self, Access, Processes, Profile};
pub use guards::GuardStatus;
use guards::Guards;
pub use route::*;
pub use service::*;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io::Read;
use std::sync::Arc;

/// Opaque command precondition. A new coordinator never reuses old consent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    session: u128,
    revision: u128,
}

#[derive(Clone, Copy, Debug)]
pub enum Dismissal {
    WindowClosed,
    Cancel,
    Timeout,
    Failure,
}

#[derive(Clone, Debug)]
pub enum Action {
    Connect(RouteId),
    Stop(RouteId),
    AllowDirect(RouteId, Group, u64),
    Dismiss(Dismissal),
    Replace(Profile),
}

pub struct Coordinator {
    rules: Arc<policy::Rules>,
    servers: Arc<[Server]>,
    specs: Arc<[RouteSpec]>,
    processes: Processes,
    routes: BTreeMap<RouteId, State>,
    guards: BTreeMap<RouteId, Guards>,
    model: Option<Model>,
    now: u64,
    version: Version,
    last_id: u64,
    global_id: u64,
    policy_revision: u128,
}

impl Coordinator {
    pub fn new(
        profile: Profile,
        engine: ModelEngine,
        network: ModelNetwork,
    ) -> Result<Self, Error> {
        let mut c = Self::deferred(profile)?;
        c.model = Some(Model::new(engine, network));
        for state in c.routes.values_mut() {
            state.inline = true;
        }
        Ok(c)
    }

    pub fn deferred(profile: Profile) -> Result<Self, Error> {
        let source = std::fs::File::open("/dev/urandom").map_err(|_| Error::SessionExhausted)?;
        Self::with_source(profile, source)
    }

    fn with_source(profile: Profile, source: impl Read) -> Result<Self, Error> {
        let rules = profile.compile()?;
        Self::from_parts(rules, profile.servers, profile.routes, source)
    }

    fn from_parts(
        rules: policy::Rules,
        servers: Vec<Server>,
        specs: Vec<RouteSpec>,
        mut source: impl Read,
    ) -> Result<Self, Error> {
        let mut bytes = [0; 16];
        source
            .read_exact(&mut bytes)
            .map_err(|_| Error::SessionExhausted)?;
        let session = u128::from_ne_bytes(bytes);
        if session == 0 {
            return Err(Error::SessionExhausted);
        }
        let exits: BTreeMap<_, _> = servers.iter().map(|s| (s.id, s.exit)).collect();
        let mut routes = BTreeMap::new();
        for spec in &specs {
            let exit = spec
                .hops
                .first()
                .and_then(|id| exits.get(id))
                .ok_or(Error::UnknownServer)?;
            routes.insert(spec.id, State::new(session, spec.id, *exit));
        }
        Ok(Self {
            rules: Arc::new(rules),
            servers: servers.into(),
            specs: specs.into(),
            processes: Processes::default(),
            routes,
            guards: BTreeMap::new(),
            model: None,
            now: 0,
            version: Version {
                session,
                revision: 0,
            },
            last_id: 0,
            global_id: 0,
            policy_revision: 0,
        })
    }

    pub fn state(&self, id: RouteId) -> Result<&State, Error> {
        self.routes.get(&id).ok_or(Error::UnknownRoute)
    }

    pub fn timer(&self, id: RouteId) -> Result<Timer, Error> {
        match self.state(id)?.recovery {
            Recovery::Scheduled(timer) => Ok(timer),
            _ => Err(Error::WrongState),
        }
    }

    pub fn now(&self) -> u64 {
        self.now
    }
    pub fn version(&self) -> Version {
        self.version
    }
    pub fn last_command(&self) -> u64 {
        self.last_id
    }

    pub fn register(&mut self, id: ProcessId, app: App, origin: Origin) -> Result<(), Error> {
        self.processes.register(id, app, origin)
    }

    pub fn exit(&mut self, id: ProcessId) -> Result<(), Error> {
        self.processes.exit(id)
    }

    pub fn decide(&self, flow: Flow<'_>) -> Decision {
        policy::decide(&self.rules, &self.processes, flow, |id| {
            self.routes.get(&id).map(|s| s.access(self.now))
        })
    }

    fn drive(&mut self, id: RouteId) -> Result<(), Error> {
        let Some(model) = self.model.as_mut() else {
            return Ok(());
        };
        let state = self.routes.get_mut(&id).ok_or(Error::UnknownRoute)?;
        while let Some(work) = state.work {
            if let Err(e) = state.complete(work, model.execute(work, self.now), self.now) {
                Self::invalidate_commands(&mut self.version, state);
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn complete_at(
        &mut self,
        at: u64,
        work: Work,
        report: Result<Inventory, Error>,
    ) -> Result<(), Error> {
        self.advance(at)?;
        self.complete(work, report)
    }

    pub fn complete(&mut self, work: Work, report: Result<Inventory, Error>) -> Result<(), Error> {
        let s = self
            .routes
            .get_mut(&work.instance.route)
            .ok_or(Error::UnknownRoute)?;
        // A misdelivered barrier reply is stale even when the supplied
        // handle happens to name a current transport operation.
        if report
            .as_ref()
            .is_ok_and(|inv| inv.path.is_some_and(|(issued, _)| issued != work))
        {
            return Err(Error::StaleEvent);
        }
        if let Some(guards) = self.guards.get_mut(&work.instance.route) {
            return guards.complete(s, &mut self.version, work, report, self.now);
        }
        let active = s.work == Some(work);
        let result = s.complete(work, report, self.now);
        if active && result.is_err() {
            Self::invalidate_commands(&mut self.version, s);
        }
        result
    }

    pub fn guard(&self, id: RouteId, group: Group) -> Result<Option<GuardStatus>, Error> {
        self.state(id)?;
        Ok(self.guards.get(&id).and_then(|guards| guards.status(group)))
    }

    /// A fresh deferred executor can serve many group barriers. A barrier
    /// report cannot inventory a transport or authorize VPN or Direct.
    pub fn request_guard(
        &mut self,
        id: RouteId,
        binding: Binding,
        operation: Operation,
    ) -> Result<(), Error> {
        if self.model.is_some() || !GuardEvidence::supports(operation) {
            return Err(Error::Unsupported);
        }
        let existing = self.guard(id, binding.group)?;
        if operation == Operation::Guard && self.version.revision == u128::MAX {
            return Err(Error::Exhausted);
        }
        // Keep inspection and cleanup available after the last member exits.
        let cleanup = operation != Operation::Guard
            && existing.is_some_and(|s| s.evidence.binding == binding);
        if binding.generation == 0
            || (!cleanup
                && !self
                    .processes
                    .supports_guard(&self.rules, binding.group, id))
        {
            return Err(Error::UnknownOwner);
        }
        let state = self.routes.get_mut(&id).ok_or(Error::UnknownRoute)?;
        if !self.guards.contains_key(&id)
            && (state.instance.generation != 0
                || state.intent != Intent::Stopped
                || state.needs_cleanup())
        {
            return Err(Error::WrongState);
        }
        let guards = self.guards.entry(id).or_default();
        guards.plan(state, binding, operation)?;
        guards.dispatch(state, &mut self.version, self.now)
    }

    pub fn recover(&mut self, id: RouteId) -> Result<(), Error> {
        let state = self.routes.get_mut(&id).ok_or(Error::UnknownRoute)?;
        if state.instance.generation != 0 || state.intent != Intent::Stopped {
            return Err(Error::WrongState);
        }
        Self::invalidate_commands(&mut self.version, state);
        state.adopt(self.now)?;
        self.drive(id)
    }

    fn invalidate_commands(version: &mut Version, state: &mut State) {
        version.revision = version.revision.saturating_add(1);
        state.changed_at = version.revision;
    }

    fn accept(&mut self, id: u64, expected: Version, route: Option<RouteId>) -> Result<(), Error> {
        if expected.session != self.version.session {
            return Err(Error::StaleVersion);
        }
        let local = match route {
            Some(r) => Some(self.routes.get_mut(&r).ok_or(Error::UnknownRoute)?),
            None => None,
        };
        let (last, required) = match local {
            Some(s) => (&mut s.last_command, s.changed_at.max(self.policy_revision)),
            None => (&mut self.global_id, self.version.revision),
        };
        if id <= *last {
            return Err(Error::Replay);
        }
        *last = id;
        self.last_id = self.last_id.max(id);
        if expected.revision < required {
            return Err(Error::StaleVersion);
        }
        Ok(())
    }

    /// Command IDs increase independently per route and in the policy scope.
    pub fn command(&mut self, id: u64, expected: Version, action: Action) -> Result<(), Error> {
        let route = match action {
            Action::Connect(r) | Action::Stop(r) | Action::AllowDirect(r, ..) => Some(r),
            _ => None,
        };
        if let Some(id) = route {
            if self.guards.contains_key(&id) && !matches!(action, Action::Stop(_)) {
                return Err(Error::Unsupported);
            }
        }
        self.accept(id, expected, route)?;
        if self.version.revision == u128::MAX {
            return match action {
                Action::Stop(id) => self.revoke(id),
                _ => Err(Error::Exhausted),
            };
        }
        match action {
            Action::Dismiss(_) => Ok(()),
            Action::Replace(candidate) => {
                let rules = candidate.compile()?;
                if candidate.servers != *self.servers || candidate.routes != *self.specs {
                    return Err(Error::TopologyChange);
                }
                let changed = self.rules.changes(&rules);
                self.swap(Arc::new(rules), changed)
            }
            Action::Connect(route) => {
                let state = self.routes.get_mut(&route).ok_or(Error::UnknownRoute)?;
                if state.work.is_some() {
                    return Err(Error::Busy);
                }
                if state.intent == Intent::Connected {
                    return Err(Error::WrongState);
                }
                self.version.revision += 1;
                state.changed_at = self.version.revision;
                state.connect(self.now)?;
                self.drive(route)
            }
            Action::Stop(route) => self.revoke(route),
            Action::AllowDirect(route, group, until) => {
                let state = self.routes.get_mut(&route).ok_or(Error::UnknownRoute)?;
                if until <= self.now || !self.processes.supports(&self.rules, group, route) {
                    return Err(Error::InvalidGrant);
                }
                if state.work.is_some() {
                    return Err(Error::Busy);
                }
                if state.debt || (state.intent == Intent::Stopped && state.needs_cleanup()) {
                    return Err(Error::WrongState);
                }
                self.version.revision += 1;
                state.changed_at = self.version.revision;
                state.stop(Some((group, until)), self.now)?;
                self.drive(route)
            }
        }
    }

    fn swap(&mut self, rules: Arc<policy::Rules>, changed: BTreeSet<RouteId>) -> Result<(), Error> {
        if self.routes.iter().any(|(id, state)| {
            if self.guards.contains_key(id) {
                changed.contains(id)
            } else {
                state.needs_cleanup()
            }
        }) {
            return Err(Error::WrongState);
        }
        let next = self
            .version
            .revision
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        for route in changed {
            if let Some(state) = self.routes.get_mut(&route) {
                state.supersede_events(self.now);
            }
        }
        self.rules = rules;
        self.version.revision = next;
        self.policy_revision = next;
        Ok(())
    }

    pub fn begin_probe(&mut self, id: RouteId) -> Result<Token, Error> {
        self.routes
            .get_mut(&id)
            .ok_or(Error::UnknownRoute)?
            .begin(self.now)
    }

    pub fn finish_probe(&mut self, token: Token, proof: Probe) -> Result<(), Error> {
        let state = self
            .routes
            .get_mut(&token.instance.route)
            .ok_or(Error::UnknownRoute)?;
        state.finish(token, proof, self.now)?;
        if state.last_fault.is_some() {
            Self::invalidate_commands(&mut self.version, state);
        }
        Ok(())
    }

    pub fn fault(&mut self, instance: Instance, reason: Fault) -> Result<(), Error> {
        let state = self
            .routes
            .get_mut(&instance.route)
            .ok_or(Error::UnknownRoute)?;
        if state.instance != instance {
            return Err(Error::StaleEvent);
        }
        if reason == Fault::Protection && state.grant_pending_or_active() {
            return self.revoke(instance.route);
        }
        if state.intent != Intent::Connected {
            return Err(Error::WrongState);
        }
        state.fail(reason, self.now);
        Self::invalidate_commands(&mut self.version, state);
        Ok(())
    }

    pub fn server_down(&mut self, id: ServerId) -> Result<(), Error> {
        if !self.servers.iter().any(|s| s.id == id) {
            return Err(Error::UnknownServer);
        }
        for spec in self.specs.iter().filter(|s| s.hops == [id]) {
            let state = self.routes.get_mut(&spec.id).ok_or(Error::UnknownRoute)?;
            if state.intent == Intent::Connected {
                state.fail(Fault::Path, self.now);
                Self::invalidate_commands(&mut self.version, state);
            }
        }
        Ok(())
    }

    /// Adapter notification for a resource still owned by its creation instance.
    /// Unlike a route snapshot this identity survives unrelated route repairs.
    pub fn resource_lost(&mut self, owner: Instance, reason: Fault) -> Result<(), Error> {
        let state = self
            .routes
            .get_mut(&owner.route)
            .ok_or(Error::UnknownRoute)?;
        state.resource_lost(owner, reason, self.now)?;
        if state.intent == Intent::Connected {
            Self::invalidate_commands(&mut self.version, state);
        }
        Ok(())
    }

    pub fn retry(&mut self, timer: Timer) -> Result<(), Error> {
        self.routes
            .get_mut(&timer.instance.route)
            .ok_or(Error::UnknownRoute)?
            .repair(timer, self.now)?;
        self.drive(timer.instance.route)
    }

    pub fn advance(&mut self, to: u64) -> Result<(), Error> {
        if to < self.now {
            return Err(Error::Clock);
        }
        self.now = to;
        let mut result = Ok(());
        for s in self.routes.values_mut() {
            if let Some(guards) = self.guards.get_mut(&s.instance.route) {
                guards.expire(s, &mut self.version, to);
                continue;
            }
            let before = (s.work, s.recovery, s.valid_until);
            s.expire(to);
            if before != (s.work, s.recovery, s.valid_until) {
                Self::invalidate_commands(&mut self.version, s);
            }
            if matches!(s.intent,Intent::Temporary{until,..} if to>=until)
                || s.requested_expired(to)
            {
                Self::invalidate_commands(&mut self.version, s);
                result = result.and(s.stop(None, to));
            }
        }
        result.and(self.drain())
    }

    fn drain(&mut self) -> Result<(), Error> {
        let mut result = Ok(());
        if let Some(model) = self.model.as_mut() {
            for s in self.routes.values_mut() {
                while let Some(w) = s.work {
                    result = result.and(s.complete(w, model.execute(w, self.now), self.now));
                }
            }
        }
        result
    }

    /// Stop remains available when the caller cannot allocate another command ID.
    pub fn revoke(&mut self, id: RouteId) -> Result<(), Error> {
        let state = self.routes.get_mut(&id).ok_or(Error::UnknownRoute)?;
        if let Some(guards) = self.guards.get_mut(&id) {
            guards.revoke_all(state)?;
            return guards.dispatch(state, &mut self.version, self.now);
        }
        if state.stopping() {
            return Ok(());
        }
        Self::invalidate_commands(&mut self.version, state);
        state.stop(None, self.now)?;
        self.drive(id)
    }

    pub fn restart(&mut self) -> Result<(), Error> {
        self.version.revision = self.version.revision.saturating_add(1);
        self.policy_revision = self.version.revision;
        let mut result = Ok(());
        for state in self.routes.values_mut() {
            result = result.and(
                if let Some(guards) = self.guards.get_mut(&state.instance.route) {
                    guards.recheck(state);
                    guards.dispatch(state, &mut self.version, self.now)
                } else if state.needs_cleanup() && state.intent != Intent::Connected {
                    state.stop(None, self.now)
                } else {
                    state.recheck(self.now)
                },
            );
        }
        result.and(self.drain())
    }
}

#[cfg(test)]
mod restart_tests;
