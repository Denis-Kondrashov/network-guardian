//! One coordinator owns the virtual clock and serializes commands and observations.
mod route;
use crate::adapters::{Engine, NetworkIsolation};
use crate::domain::*;
use crate::policy::{self, Access, Processes, Profile};
pub use route::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Opaque command precondition. A new coordinator never reuses old consent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    session: u64,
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

pub struct Coordinator<E, N> {
    rules: policy::Rules,
    servers: Vec<Server>,
    specs: Vec<RouteSpec>,
    processes: Processes,
    routes: BTreeMap<RouteId, State>,
    engine: E,
    network: N,
    now: u64,
    version: Version,
    last_id: u64,
}

impl<E: Engine, N: NetworkIsolation> Coordinator<E, N> {
    pub fn new(profile: Profile, engine: E, network: N) -> Result<Self, Error> {
        let rules = profile.compile()?;
        // Process-local uniqueness only. No route or policy state is shared.
        static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);
        let session = NEXT_SESSION
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::SessionExhausted)?;
        let mut routes = BTreeMap::new();
        for spec in &profile.routes {
            let server = profile
                .servers
                .iter()
                .find(|server| Some(&server.id) == spec.hops.first())
                .ok_or(Error::UnknownServer)?;
            routes.insert(spec.id, State::new(session, spec.id, server.exit));
        }
        Ok(Self {
            rules,
            servers: profile.servers,
            specs: profile.routes,
            processes: Processes::default(),
            routes,
            engine,
            network,
            now: 0,
            version: Version {
                session,
                revision: 0,
            },
            last_id: 0,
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

    /// Command IDs increase across all clients of the simulated controller.
    pub fn command(&mut self, id: u64, expected: Version, action: Action) -> Result<(), Error> {
        if expected.session != self.version.session {
            return Err(Error::StaleVersion);
        }
        if id <= self.last_id {
            return Err(Error::Replay);
        }
        self.last_id = id;
        if self.version != expected {
            return Err(Error::StaleVersion);
        }
        match action {
            Action::Dismiss(_) => Ok(()),
            Action::Replace(candidate) => {
                let rules = candidate.compile()?;
                if candidate.servers != self.servers || candidate.routes != self.specs {
                    return Err(Error::TopologyChange);
                }
                if self.routes.values().any(State::needs_cleanup) {
                    return Err(Error::WrongState);
                }
                for (&route, state) in &mut self.routes {
                    if !self.rules.same_rules_for(&rules, route) {
                        state.supersede_events(self.now);
                    }
                }
                self.rules = rules;
                self.version.revision += 1;
                Ok(())
            }
            Action::Connect(route) => {
                let state = self.routes.get_mut(&route).ok_or(Error::UnknownRoute)?;
                if state.intent == Intent::Connected {
                    return Err(Error::WrongState);
                }
                self.version.revision += 1;
                state.connect(&mut self.engine, &mut self.network, self.now)
            }
            Action::Stop(route) => {
                let state = self.routes.get_mut(&route).ok_or(Error::UnknownRoute)?;
                self.version.revision += 1;
                state.stop(&mut self.engine, &mut self.network)
            }
            Action::AllowDirect(route, group, until) => {
                let state = self.routes.get_mut(&route).ok_or(Error::UnknownRoute)?;
                if until <= self.now || !self.processes.supports(&self.rules, group, route) {
                    return Err(Error::InvalidGrant);
                }
                self.version.revision += 1;
                state.stop(&mut self.engine, &mut self.network)?;
                state.grant(group, until);
                Ok(())
            }
        }
    }

    pub fn begin_probe(&mut self, id: RouteId) -> Result<Token, Error> {
        self.routes
            .get_mut(&id)
            .ok_or(Error::UnknownRoute)?
            .begin(self.now)
    }

    pub fn finish_probe(&mut self, token: Token, proof: Probe) -> Result<(), Error> {
        self.routes
            .get_mut(&token.instance.route)
            .ok_or(Error::UnknownRoute)?
            .finish(token, proof, self.now)
    }

    pub fn fault(&mut self, instance: Instance, reason: Fault) -> Result<(), Error> {
        let state = self
            .routes
            .get_mut(&instance.route)
            .ok_or(Error::UnknownRoute)?;
        if state.instance != instance {
            return Err(Error::StaleEvent);
        }
        if state.intent != Intent::Connected {
            return Err(Error::WrongState);
        }
        state.fail(reason, self.now);
        Ok(())
    }

    /// Adapter notification for a resource still owned by its creation instance.
    /// Unlike a route snapshot this identity survives unrelated route repairs.
    pub fn resource_lost(&mut self, owner: Instance, reason: Fault) -> Result<(), Error> {
        self.routes
            .get_mut(&owner.route)
            .ok_or(Error::UnknownRoute)?
            .resource_lost(owner, reason, self.now)
    }

    pub fn retry(&mut self, timer: Timer) -> Result<(), Error> {
        self.routes
            .get_mut(&timer.instance.route)
            .ok_or(Error::UnknownRoute)?
            .repair(timer, &mut self.engine, &mut self.network, self.now)
    }

    pub fn advance(&mut self, to: u64) -> Result<(), Error> {
        if to < self.now {
            return Err(Error::Clock);
        }
        self.now = to;
        let mut result = Ok(());
        for state in self.routes.values_mut() {
            state.expire(to);
            if matches!(state.intent, Intent::Temporary { until, .. } if to >= until) {
                self.version.revision += 1;
                // A cleanup error on A must never postpone revocation on B.
                result = result.and(state.stop(&mut self.engine, &mut self.network));
            }
        }
        result
    }

    /// Simulate loss of controller observations, keeping the inventory of local workers.
    pub fn restart(&mut self) -> Result<(), Error> {
        self.version.revision += 1;
        let mut result = Ok(());
        for state in self.routes.values_mut() {
            if state.needs_cleanup() {
                result = result.and(state.stop(&mut self.engine, &mut self.network));
            } else {
                state.recheck(self.now);
            }
        }
        result
    }
}
