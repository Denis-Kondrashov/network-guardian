//! Restricted executor for a fresh, private set of child processes. Uses the
//! same route states, command fencing, Work serials, deadlines and retry timers.
//! Never expose a mutable Coordinator or accept transport/Guard evidence here.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnginePolicy {
    enabled: bool,
    auto_restart: bool,
    initial: u64,
    maximum: u64,
    stable: u64,
}

impl Default for EnginePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_restart: true,
            initial: RECOVERY_DELAYS[0],
            maximum: RECOVERY_DELAYS[RECOVERY_DELAYS.len() - 1],
            stable: ENGINE_STABLE_SECS,
        }
    }
}

impl EnginePolicy {
    pub fn new(
        enabled: bool,
        auto_restart: bool,
        initial: u64,
        maximum: u64,
        stable: u64,
    ) -> Result<Self, Error> {
        if initial < RECOVERY_DELAYS[0]
            || initial > maximum
            || maximum > RECOVERY_DELAYS[RECOVERY_DELAYS.len() - 1]
            || !(1..=86400).contains(&stable)
        {
            return Err(Error::WrongState);
        }
        Ok(Self {
            enabled,
            auto_restart,
            initial,
            maximum,
            stable,
        })
    }
    pub fn enabled(self) -> bool {
        self.enabled
    }
    pub fn auto_restart(self) -> bool {
        self.auto_restart
    }
    pub fn stable_secs(self) -> u64 {
        self.stable
    }
    pub fn with_auto_restart(self, value: bool) -> Self {
        Self {
            auto_restart: value,
            ..self
        }
    }

    // Include the exact first delay, every interior ladder step, then the cap.
    pub(super) fn delay(self, index: usize) -> u64 {
        std::iter::once(self.initial)
            .chain(
                RECOVERY_DELAYS
                    .into_iter()
                    .filter(|&n| self.initial < n && n < self.maximum),
            )
            .nth(index)
            .unwrap_or(self.maximum)
    }
}

pub struct EngineRuntime {
    // Only local slots are mutable. Preserve generation and Work fences on undo.
    retired: Option<BTreeMap<RouteId, (u64, u64)>>,
    coordinator: Coordinator,
    // Keep the exact executor receipt across cancellation or expiry. It
    // cannot grant readiness, only prevent overlap and authorize cleanup.
    launching: BTreeMap<RouteId, Work>,
}

impl EngineRuntime {
    pub fn new(profile: Profile) -> Result<Self, Error> {
        Ok(Self {
            coordinator: Coordinator::deferred(profile)?,
            retired: None,
            launching: BTreeMap::new(),
        })
    }

    /// Empty private session. No server, profile, routing or Guard capability.
    pub fn local() -> Result<Self, Error> {
        let source = std::fs::File::open("/dev/urandom").map_err(|_| Error::SessionExhausted)?;
        Ok(Self {
            coordinator: Coordinator::from_parts(
                policy::Rules::engine_only(),
                vec![],
                vec![],
                source,
            )?,
            launching: BTreeMap::new(),
            retired: Some(BTreeMap::new()),
        })
    }

    pub fn add(&mut self, id: RouteId, policy: EnginePolicy) -> Result<(), Error> {
        let retired = self.retired.as_mut().ok_or(Error::Unsupported)?;
        if self.coordinator.routes.contains_key(&id) {
            return Err(Error::Duplicate);
        }
        let mut state = State::new(self.coordinator.version.session, id, Ipv4Addr::UNSPECIFIED);
        if let Some((generation, serial)) = retired.remove(&id) {
            state.instance.generation = generation;
            state.serial = serial;
        }
        state.engine_policy = policy;
        self.coordinator.routes.insert(id, state);
        Ok(())
    }

    pub fn remove(&mut self, id: RouteId) -> Result<(), Error> {
        let s = self.state(id)?;
        if s.intent != Intent::Stopped || s.needs_cleanup() || self.launching.contains_key(&id) {
            return Err(Error::Busy);
        }
        let fence = (s.instance.generation, s.serial);
        self.retired
            .as_mut()
            .ok_or(Error::Unsupported)?
            .insert(id, fence);
        self.coordinator.routes.remove(&id);
        Ok(())
    }

    /// Recalculate the pending attempt from its original fault, without
    /// consuming an attempt or accepting an old Timer after a policy change.
    pub fn configure(&mut self, id: RouteId, policy: EnginePolicy) -> Result<(), Error> {
        if !policy.enabled
            || (!policy.auto_restart && matches!(self.state(id)?.recovery, Recovery::Scheduled(_)))
        {
            self.stop(id)?;
        }
        let s = self.route(id)?;
        let old = s.engine_policy;
        if let Recovery::Scheduled(mut timer) = s.recovery {
            if (old.initial, old.maximum) != (policy.initial, policy.maximum) {
                let index = s.backoff.saturating_sub(1);
                let fault = timer.due.saturating_sub(old.delay(index));
                timer.due = fault.checked_add(policy.delay(index)).ok_or(Error::Clock)?;
                s.sequence = s.sequence.checked_add(1).ok_or(Error::Exhausted)?;
                timer.sequence = s.sequence;
                s.recovery = Recovery::Scheduled(timer);
            }
        }
        s.engine_policy = policy;
        Ok(())
    }

    pub fn state(&self, id: RouteId) -> Result<&State, Error> {
        self.coordinator.state(id)
    }

    pub fn advance(&mut self, now: u64) -> Result<(), Error> {
        self.coordinator.advance(now)
    }

    pub fn now(&self) -> u64 {
        self.coordinator.now()
    }

    fn route(&mut self, id: RouteId) -> Result<&mut State, Error> {
        self.coordinator
            .routes
            .get_mut(&id)
            .ok_or(Error::UnknownRoute)
    }

    fn active(&mut self, work: Work) -> Result<&mut State, Error> {
        let now = self.now();
        let state = self.route(work.instance.route)?;
        state.check_work(work, now)?;
        Ok(state)
    }

    /// The caller owns the entire process slot. No takeover or external
    /// resources exist here. Only start after retirement of the previous slot.
    pub fn start(&mut self, id: RouteId, retry: Option<Timer>) -> Result<Work, Error> {
        let s = self.state(id)?;
        if !s.engine_policy.enabled || (retry.is_some() && !s.engine_policy.auto_restart) {
            return Err(Error::WrongState);
        }
        if s.engine.is_some() || s.work.is_some() || self.launching.contains_key(&id) {
            return Err(Error::Busy);
        }
        if let Some(timer) = retry {
            if timer.instance.route != id {
                return Err(Error::StaleEvent);
            }
            self.coordinator.retry(timer)?;
        } else {
            let serial = s.last_command.checked_add(1).ok_or(Error::Exhausted)?;
            self.coordinator
                .command(serial, self.coordinator.version(), Action::Connect(id))?;
        }
        // The initial Inspect concerns only this known empty child slot.
        // No report of an empty transport inventory is manufactured.
        let now = self.now();
        let s = self.route(id)?;
        s.transport = Transport::Off;
        s.issue(
            Operation::Start,
            Some(Resource {
                instance: s.instance,
                kind: Kind::Engine,
            }),
            None,
            now,
        )?;
        let work = s.work.ok_or(Error::WrongState)?;
        self.launching.insert(id, work);
        Ok(work)
    }

    /// Only for a definitive failure where no process was created.
    pub fn launch_failed(&mut self, work: Work, reason: Error) -> Result<(), Error> {
        let id = work.instance.route;
        if self.launching.get(&id) != Some(&work) {
            return Err(Error::StaleEvent);
        }
        let now = self.now();
        let s = self.route(id)?;
        if s.work == Some(work) {
            s.failed(reason, now);
        } else if s.work.is_some() || s.error == Some(Error::Observation) {
            return Err(Error::StaleEvent);
        }
        s.debt = false;
        self.launching.remove(&id);
        self.cancel_disabled_retry(id)
    }

    fn owns(&self, owner: Instance) -> Result<bool, Error> {
        let s = self.state(owner.route)?;
        Ok(self
            .launching
            .get(&owner.route)
            .is_some_and(|w| w.instance == owner)
            || (s.instance.same_session(owner) && s.engine == Some(owner.generation)))
    }

    pub fn inspect(&mut self, owner: Instance) -> Result<Work, Error> {
        if !self.owns(owner)? {
            return Err(Error::StaleEvent);
        }
        let now = self.now();
        let s = self.route(owner.route)?;
        if s.instance != owner
            || s.intent != Intent::Connected
            || s.work.is_some()
            || matches!(s.recovery, Recovery::Scheduled(_))
        {
            return Err(Error::StaleEvent);
        }
        s.issue(Operation::Inspect, None, None, now)?;
        s.work.ok_or(Error::WrongState)
    }

    /// Inconclusive reads require targeted inspection. Never start a second
    /// process just because a currently owned process cannot be observed.
    pub fn uncertain(&mut self, work: Work) -> Result<(), Error> {
        let s = self.active(work)?;
        s.work = None;
        s.engine_since = None;
        s.error = Some(Error::Observation);
        s.debt = true;
        Ok(())
    }

    /// Only a later fresh read of the same running instance can clear backoff.
    pub fn running(&mut self, work: Work, stable: bool) -> Result<(), Error> {
        let now = self.now();
        let s = self.active(work)?;
        if !matches!(work.operation, Operation::Start | Operation::Inspect)
            || s.intent != Intent::Connected
        {
            return Err(Error::WrongState);
        }
        if s.engine.is_none() {
            s.engine_since = Some(now);
            s.record(Resource {
                instance: s.instance,
                kind: Kind::Engine,
            });
        } else if s.engine_since.is_none() || s.debt {
            s.engine_since = Some(now);
        } else if stable
            && work.operation == Operation::Inspect
            && s.engine_since
                .is_some_and(|start| now.saturating_sub(start) >= s.engine_policy.stable_secs())
        {
            s.backoff = 0;
        }
        s.work = None;
        s.replace_engine = false;
        s.settled();
        s.recovery = Recovery::Idle;
        s.transport = Transport::Off;
        self.launching.remove(&work.instance.route);
        Ok(())
    }

    /// Cancel intent and any timer immediately, even with Start in flight.
    /// The caller must still retire a known or late-arriving child.
    pub fn stop(&mut self, id: RouteId) -> Result<(), Error> {
        if self.state(id)?.intent == Intent::Stopped {
            return Ok(());
        }
        let backoff = self.state(id)?.backoff;
        self.coordinator.revoke(id)?;
        let pending = self.launching.contains_key(&id);
        let s = self.route(id)?;
        s.work = None;
        s.debt = s.engine.is_some() || pending;
        s.backoff = backoff;
        Ok(())
    }

    /// Select the exact old target after a confirmed exit or user cancellation.
    pub fn cleanup(&mut self, owner: Instance) -> Result<Work, Error> {
        if !self.owns(owner)? {
            return Err(Error::StaleEvent);
        }
        let now = self.now();
        let s = self.route(owner.route)?;
        if s.work.is_some_and(|w| w.operation == Operation::Stop)
            || !s.instance.same_session(owner)
            || (s.intent == Intent::Connected && owner != s.instance)
            || (s.intent == Intent::Stopped
                && owner.generation.checked_add(1) != Some(s.instance.generation))
            || s.engine
                .is_some_and(|generation| generation != owner.generation)
        {
            return Err(Error::StaleEvent);
        }
        s.debt = true;
        s.issue(
            Operation::Stop,
            Some(Resource {
                instance: owner,
                kind: Kind::Engine,
            }),
            None,
            now,
        )?;
        s.work.ok_or(Error::WrongState)
    }

    /// Deliver a verified loss only once, after the registry has confirmed
    /// absence and released every reference. An intentional Stop never retries.
    pub fn retired(&mut self, work: Work) -> Result<(), Error> {
        let now = self.now();
        let s = self.active(work)?;
        if work.operation != Operation::Stop {
            return Err(Error::WrongState);
        }
        let owner = work.target.ok_or(Error::WrongState)?.instance;
        s.work = None;
        s.settled();
        if s.intent == Intent::Connected {
            if s.engine.is_some() {
                self.coordinator.resource_lost(owner, Fault::Engine)?;
            } else {
                s.failed(Error::Adapter(Operation::Start), now);
                s.debt = false;
            }
        }
        self.route(owner.route)?.engine = None;
        self.launching.remove(&owner.route);
        self.cancel_disabled_retry(owner.route)
    }

    fn cancel_disabled_retry(&mut self, id: RouteId) -> Result<(), Error> {
        if !self.state(id)?.engine_policy.auto_restart {
            self.stop(id)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::{profile, A, B};

    #[test]
    fn exhausted_engine_identifiers_block_only_the_target() {
        for serial in [true, false] {
            let mut runtime = EngineRuntime::new(profile()).unwrap();
            let s = runtime.route(A).unwrap();
            if serial {
                s.serial = u64::MAX - 1;
            } else {
                s.instance.generation = u64::MAX;
            }
            assert_eq!(runtime.start(A, None), Err(Error::Exhausted));
            assert!(runtime.state(A).unwrap().debt);
            assert!(runtime.state(A).unwrap().work.is_none());
            runtime.start(B, None).unwrap();
        }
    }
}
