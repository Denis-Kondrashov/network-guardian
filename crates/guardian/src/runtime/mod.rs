//! One coordinator owns the virtual clock and serializes commands and observations.
mod route;
use crate::adapters::{Engine, NetworkIsolation};
use crate::domain::*;
use crate::policy::{self, Access, Processes, Profile};
pub use route::*;
use std::collections::BTreeMap;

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
    profile: Profile,
    processes: Processes,
    routes: BTreeMap<RouteId, State>,
    engine: E,
    network: N,
    now: u64,
    version: u64,
    last_id: u64,
}

impl<E: Engine, N: NetworkIsolation> Coordinator<E, N> {
    pub fn new(profile: Profile, engine: E, network: N) -> Result<Self, Error> {
        profile.validate()?;
        let mut routes = BTreeMap::new();
        for spec in &profile.routes {
            let server = profile
                .servers
                .iter()
                .find(|server| Some(&server.id) == spec.hops.first())
                .ok_or(Error::UnknownServer)?;
            routes.insert(spec.id, State::new(spec.id, server.exit));
        }
        Ok(Self {
            profile,
            processes: Processes::default(),
            routes,
            engine,
            network,
            now: 0,
            version: 0,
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
    pub fn version(&self) -> u64 {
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
        policy::decide(&self.profile, &self.processes, flow, |id| {
            self.routes.get(&id).map(|s| s.access(self.now))
        })
    }

    /// Command IDs increase across all clients of the simulated controller.
    pub fn command(&mut self, id: u64, expected: u64, action: Action) -> Result<(), Error> {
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
                candidate.validate()?;
                if candidate.servers != self.profile.servers
                    || candidate.routes != self.profile.routes
                {
                    return Err(Error::TopologyChange);
                }
                if self.routes.values().any(|s| s.direct_open) {
                    return Err(Error::WrongState);
                }
                for (&route, state) in &mut self.routes {
                    if !self.profile.same_rules_for(&candidate, route) {
                        state.supersede_events();
                    }
                }
                self.profile = candidate;
                self.version += 1;
                Ok(())
            }
            Action::Connect(route) => {
                let state = self.routes.get_mut(&route).ok_or(Error::UnknownRoute)?;
                if state.intent == Intent::Connected {
                    return Err(Error::WrongState);
                }
                self.version += 1;
                state.connect(&mut self.engine, &mut self.network, self.now)
            }
            Action::Stop(route) => {
                let state = self.routes.get_mut(&route).ok_or(Error::UnknownRoute)?;
                self.version += 1;
                state.stop(&mut self.engine, &mut self.network)
            }
            Action::AllowDirect(route, group, until) => {
                let state = self.routes.get_mut(&route).ok_or(Error::UnknownRoute)?;
                if until <= self.now || !self.processes.supports(&self.profile, group, route) {
                    return Err(Error::InvalidGrant);
                }
                self.version += 1;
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
                self.version += 1;
                // A cleanup error on A must never postpone revocation on B.
                result = result.and(state.stop(&mut self.engine, &mut self.network));
            }
        }
        result
    }

    /// Simulate loss of controller observations, keeping the inventory of local workers.
    pub fn restart(&mut self) -> Result<(), Error> {
        self.version += 1;
        let mut result = Ok(());
        for state in self.routes.values_mut() {
            if matches!(state.intent, Intent::Temporary { .. }) {
                result = result.and(state.stop(&mut self.engine, &mut self.network));
            } else {
                state.recheck();
            }
        }
        result
    }
}
