mod engine;
use super::*;
use crate::adapters::{Inventory, Kind, Lease, Resource, Work};
pub use engine::{EnginePolicy, EngineRuntime};
pub const OP_TIMEOUT_SECS: u64 = 5;
use std::net::Ipv4Addr;

pub const FRESHNESS: u64 = 120;
pub const ENGINE_STABLE_SECS: u64 = 10;
pub const RECOVERY_DELAYS: [u64; 6] = [1, 2, 5, 10, 30, 60];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    Connected,
    Stopped,
    Temporary { group: Group, until: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Off,
    Starting,
    Checking,
    Available,
    Degraded,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    Idle,
    Scheduled(Timer),
    Running,
    Rechecking,
    NeedsConfig,
    ClockExhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Engine,
    Tun,
    Dns,
    Protection,
    Path,
    Offline,
    WrongExit,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub protection: Protection,
    pub engine: bool,
    pub tun: bool,
    pub dns: bool,
    pub exit: Option<Ipv4Addr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    pub(super) instance: Instance,
    pub(super) sequence: u64,
    pub(super) expires: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timer {
    pub(super) instance: Instance,
    pub due: u64,
    pub(super) sequence: u64,
}

// Each simulated resource is identified by (owner, kind, successful creation count).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resources {
    pub owner: RouteId,
    pub starts: u64,
    pub tuns: u64,
    pub dns: u64,
    pub direct_closures: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub(super) last_command: u64,
    pub(super) changed_at: u128,
    pub instance: Instance,
    pub intent: Intent,
    pub protection: Protection,
    pub transport: Transport,
    pub recovery: Recovery,
    pub resources: Resources,
    pub recoveries: u64,
    pub last_fault: Option<Fault>,
    pub valid_until: Option<u64>,
    expected_exit: Ipv4Addr,
    pub(super) sequence: u64,
    pending: Option<Token>,
    dispatch_by: Option<u64>,
    backoff: usize,
    pub engine_policy: EnginePolicy,
    engine_since: Option<u64>,
    // Route generation at creation of each still-owned resource.
    engine: Option<u64>,
    tun: Option<u64>,
    dns: Option<u64>,
    replace_engine: bool,
    pub permit: Option<Lease>,
    requested: Option<Lease>,
    closing: bool,
    pub work: Option<Work>,
    pub debt: bool,
    pub error: Option<Error>,
    serial: u64,
    adopted: bool,
    pub(super) inline: bool,
}

impl State {
    pub(super) fn new(session: u128, route: RouteId, expected_exit: Ipv4Addr) -> Self {
        Self {
            last_command: 0,
            changed_at: 0,
            instance: Instance {
                session,
                route,
                generation: 0,
            },
            intent: Intent::Stopped,
            protection: Protection::Unknown,
            transport: Transport::Off,
            recovery: Recovery::Idle,
            resources: Resources {
                owner: route,
                starts: 0,
                tuns: 0,
                dns: 0,
                direct_closures: 0,
            },
            recoveries: 0,
            last_fault: None,
            valid_until: None,
            expected_exit,
            sequence: 0,
            pending: None,
            dispatch_by: None,
            backoff: 0,
            engine_policy: EnginePolicy::default(),
            engine_since: None,
            engine: None,
            tun: None,
            dns: None,
            replace_engine: false,
            permit: None,
            requested: None,
            closing: false,
            work: None,
            debt: false,
            error: None,
            serial: 0,
            adopted: false,
            inline: false,
        }
    }

    pub(super) fn access(&self, now: u64) -> Access {
        if self.work.is_some() || self.debt {
            return Access::Deny(Block::NotReady);
        }
        match self.intent {
            Intent::Temporary { group, until } if now < until && self.permit.is_some() => {
                Access::Exception(group)
            }
            Intent::Temporary { .. } | Intent::Stopped => Access::Deny(Block::Stopped),
            Intent::Connected if self.protection != Protection::Confirmed => {
                Access::Deny(Block::Protection)
            }
            Intent::Connected
                if self.transport == Transport::Available
                    && self.valid_until.is_some_and(|until| now < until)
                    && self.engine.is_some()
                    && self.tun.is_some()
                    && self.dns.is_some()
                    && self.permit.is_none() =>
            {
                Access::Ready
            }
            Intent::Connected => Access::Deny(Block::NotReady),
        }
    }

    pub(super) fn needs_cleanup(&self) -> bool {
        self.debt
            || self.closing
            || self.permit.is_some()
            || self.requested.is_some()
            || (self.intent == Intent::Stopped && (self.engine.is_some() || self.work.is_some()))
    }

    pub(super) fn resource_lost(
        &mut self,
        source: Instance,
        reason: Fault,
        now: u64,
    ) -> Result<(), Error> {
        let owner = match reason {
            Fault::Engine => self.engine,
            Fault::Tun => self.tun,
            Fault::Dns => self.dns,
            _ => None,
        };
        if source.session != self.instance.session || owner != Some(source.generation) {
            return Err(Error::StaleEvent);
        }
        if self.intent == Intent::Connected {
            self.fail(reason, now);
        } else {
            // Forget lost cached resources without reconnecting a stopped route.
            match reason {
                Fault::Tun => self.tun = None,
                Fault::Dns => self.dns = None,
                _ => return Err(Error::WrongState),
            }
        }
        Ok(())
    }

    fn invalidate(&mut self) {
        self.dispatch_by = None;
        self.pending = None;
        self.valid_until = None;
    }

    fn schedule(&mut self, now: u64) {
        if matches!(
            self.recovery,
            Recovery::Scheduled(_) | Recovery::NeedsConfig
        ) {
            return;
        }
        let Some(due) = now.checked_add(self.engine_policy.delay(self.backoff)) else {
            self.recovery = Recovery::ClockExhausted;
            return;
        };
        let Some(sequence) = self.sequence.checked_add(1) else {
            self.exhaust();
            return;
        };
        self.sequence = sequence;
        self.recovery = Recovery::Scheduled(Timer {
            instance: self.instance,
            due,
            sequence: self.sequence,
        });
        self.backoff = (self.backoff + 1).min(RECOVERY_DELAYS.len());
    }

    pub(super) fn fail(&mut self, reason: Fault, now: u64) {
        self.invalidate();
        if self.work.take().is_some() {
            self.debt = true;
        }
        self.last_fault = Some(reason);
        self.transport = match reason {
            Fault::Path | Fault::Expired => Transport::Degraded,
            _ => Transport::Unavailable,
        };
        match reason {
            Fault::Engine => self.replace_engine = true,
            Fault::Tun => self.tun = None,
            Fault::Dns => self.dns = None,
            Fault::Protection => self.protection = Protection::Broken,
            Fault::WrongExit => self.recovery = Recovery::NeedsConfig,
            _ => (),
        }
        self.schedule(now);
    }

    // All time-driven transitions in Coordinator::advance and Service::tick.
    pub(super) fn next_deadline(&self) -> Option<u64> {
        [
            self.work.and_then(|w| u64::try_from(w.deadline).ok()),
            self.pending.map(|p| p.expires),
            self.dispatch_by,
            self.valid_until,
            self.requested.map(|p| p.until),
            match self.intent {
                Intent::Temporary { until, .. } => Some(until),
                _ => None,
            },
            match self.recovery {
                Recovery::Scheduled(timer) => Some(timer.due),
                _ => None,
            },
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub(super) fn expire(&mut self, now: u64) {
        if self.work.is_some_and(|w| u128::from(now) >= w.deadline) {
            self.failed(Error::Timeout, now);
        } else if self.pending.is_some_and(|p| now >= p.expires)
            || self.dispatch_by.is_some_and(|by| now >= by)
        {
            self.fail(Fault::Expired, now);
        } else if self.valid_until.is_some_and(|until| now >= until) {
            if self.pending.is_some() {
                // Only the previous evidence expired. Deny until the newer probe finishes.
                self.valid_until = None;
                self.transport = Transport::Checking;
            } else {
                self.fail(Fault::Expired, now);
            }
        }
    }

    fn await_probe(&mut self, now: u64) {
        self.dispatch_by = now.checked_add(FRESHNESS);
        if self.dispatch_by.is_some() {
            self.transport = Transport::Starting;
            self.recovery = Recovery::Rechecking;
        } else {
            self.transport = Transport::Unavailable;
            self.recovery = Recovery::ClockExhausted;
        }
    }

    pub(super) fn begin(&mut self, now: u64) -> Result<Token, Error> {
        if self.debt
            || self.work.is_some()
            || self.pending.is_some()
            || !matches!(self.transport, Transport::Starting | Transport::Available)
        {
            return Err(Error::WrongState);
        }
        let expires = now.checked_add(FRESHNESS).ok_or(Error::Clock)?;
        self.sequence = self.sequence.checked_add(1).ok_or_else(|| self.exhaust())?;
        let token = Token {
            instance: self.instance,
            sequence: self.sequence,
            expires,
        };
        self.dispatch_by = None;
        self.pending = Some(token);
        if self.transport == Transport::Starting {
            self.transport = Transport::Checking;
        }
        self.recovery = Recovery::Rechecking;
        Ok(token)
    }

    pub(super) fn finish(&mut self, token: Token, proof: Probe, now: u64) -> Result<(), Error> {
        if self.pending != Some(token) || now >= token.expires {
            return Err(Error::StaleEvent);
        }
        self.pending = None;
        // Preserve all local losses, even if the same observation failed several checks.
        self.replace_engine |= !proof.engine;
        if !proof.tun {
            self.tun = None;
        }
        if !proof.dns {
            self.dns = None;
        }
        let fault = if proof.exit.is_some_and(|exit| exit != self.expected_exit) {
            Some(Fault::WrongExit)
        } else if proof.protection != Protection::Confirmed {
            Some(Fault::Protection)
        } else if !proof.engine {
            Some(Fault::Engine)
        } else if !proof.tun {
            Some(Fault::Tun)
        } else if !proof.dns {
            Some(Fault::Dns)
        } else if proof.exit.is_none() {
            Some(Fault::Path)
        } else {
            None
        };
        if let Some(reason) = fault {
            self.fail(reason, now);
        } else {
            self.valid_until = Some(token.expires);
            self.recovery = Recovery::Idle;
            self.transport = Transport::Available;
            self.last_fault = None;
            self.backoff = 0;
        }
        self.protection = proof.protection;
        Ok(())
    }

    pub(super) fn grant_pending_or_active(&self) -> bool {
        self.requested.is_some() || self.permit.is_some()
    }

    pub(super) fn stopping(&self) -> bool {
        self.intent == Intent::Stopped && self.requested.is_none() && self.work.is_some()
    }

    pub(super) fn requested_expired(&self, now: u64) -> bool {
        self.requested.is_some_and(|p| now >= p.until)
    }

    fn exhaust(&mut self) -> Error {
        self.invalidate();
        self.work = None;
        self.requested = None;
        self.debt = true;
        self.error = Some(Error::Exhausted);
        self.transport = Transport::Unavailable;
        self.recovery = Recovery::ClockExhausted;
        Error::Exhausted
    }

    fn bump(&mut self) -> Result<(), Error> {
        self.instance.generation = self
            .instance
            .generation
            .checked_add(1)
            .ok_or_else(|| self.exhaust())?;
        Ok(())
    }

    pub(super) fn stop(&mut self, grant: Option<(Group, u64)>, now: u64) -> Result<(), Error> {
        self.invalidate();
        self.closing |= self.permit.take().is_some();
        self.intent = Intent::Stopped;
        self.protection = Protection::Unknown;
        self.transport = Transport::Off;
        self.recovery = Recovery::Idle;
        self.backoff = 0;
        self.last_fault = None;
        self.adopted = false;
        self.bump()?;
        self.requested = grant.map(|(group, until)| Lease {
            instance: self.instance,
            group,
            until,
        });
        self.issue(Operation::Inspect, None, None, now)
    }

    pub(super) fn connect(&mut self, now: u64) -> Result<(), Error> {
        self.requested = None;
        self.closing |= self.permit.take().is_some();
        self.intent = Intent::Connected;
        self.prepare(now)
    }

    pub(super) fn repair(&mut self, timer: Timer, now: u64) -> Result<(), Error> {
        if self.recovery != Recovery::Scheduled(timer) {
            return Err(Error::StaleEvent);
        }
        if now < timer.due {
            return Err(Error::WrongState);
        }
        self.recoveries = self.recoveries.saturating_add(1);
        self.prepare(now)
    }

    fn prepare(&mut self, now: u64) -> Result<(), Error> {
        self.invalidate();
        if now.checked_add(FRESHNESS).is_none() {
            self.recovery = Recovery::ClockExhausted;
            self.transport = Transport::Unavailable;
            return Err(Error::Clock);
        }
        self.recovery = Recovery::Running;
        self.transport = Transport::Starting;
        // No creation is dispatched until takeover's first Inspect succeeds.
        // Retry that read under the same resource identity, with a new serial.
        if (!self.adopted || self.instance.generation == 0)
            && (self.engine.is_none()
                || self.replace_engine
                || self.tun.is_none()
                || self.dns.is_none())
        {
            self.bump()?;
            self.protection = Protection::Unknown;
        }
        self.issue(Operation::Inspect, None, None, now)
    }

    pub(super) fn adopt(&mut self, now: u64) -> Result<(), Error> {
        self.adopted = true;
        self.connect(now)
    }

    pub(super) fn request_guard(
        &mut self,
        binding: Binding,
        operation: Operation,
        now: u64,
    ) -> Result<(), Error> {
        if self.instance.generation == 0 {
            self.bump()?;
        }
        self.issue_work(Some(binding), operation, None, None, now)
    }

    fn issue(
        &mut self,
        operation: Operation,
        target: Option<Resource>,
        lease: Option<Lease>,
        now: u64,
    ) -> Result<(), Error> {
        self.issue_work(None, operation, target, lease, now)
    }

    fn issue_work(
        &mut self,
        binding: Option<Binding>,
        operation: Operation,
        target: Option<Resource>,
        lease: Option<Lease>,
        now: u64,
    ) -> Result<(), Error> {
        // Inline effects complete at the same instant even at the last tick.
        // A deferred effect must have a reachable deadline.
        let mut deadline = u128::from(now) + u128::from(OP_TIMEOUT_SECS);
        if !self.inline {
            if now == u64::MAX {
                self.failed(Error::Clock, now);
                self.recovery = Recovery::ClockExhausted;
                return Err(Error::Clock);
            }
            deadline = deadline.min(u128::from(u64::MAX));
        }
        self.serial = self.serial.checked_add(1).ok_or_else(|| self.exhaust())?;
        self.work = Some(Work {
            binding,
            instance: self.instance,
            operation,
            target,
            lease,
            sequence: self.serial,
            revision: self.changed_at,
            deadline,
        });
        Ok(())
    }

    fn slot(&mut self, k: Kind) -> &mut Option<u64> {
        match k {
            Kind::Engine => &mut self.engine,
            Kind::Tun => &mut self.tun,
            Kind::Dns => &mut self.dns,
        }
    }

    fn record(&mut self, r: Resource) {
        *self.slot(r.kind) = Some(r.instance.generation);
        let count = match r.kind {
            Kind::Engine => &mut self.resources.starts,
            Kind::Tun => &mut self.resources.tuns,
            Kind::Dns => &mut self.resources.dns,
        };
        *count = count.saturating_add(1);
    }

    pub(super) fn failed(&mut self, error: Error, now: u64) {
        self.work = None;
        self.requested = None;
        self.debt = true;
        self.error = Some(error);
        self.invalidate();
        if self.intent == Intent::Connected {
            self.transport = Transport::Unavailable;
            self.schedule(now);
        }
    }

    pub(super) fn check_work(&self, work: Work, now: u64) -> Result<(), Error> {
        if self.work != Some(work)
            || work.instance != self.instance
            || work.revision != self.changed_at
            || u128::from(now) >= work.deadline
        {
            return Err(Error::StaleEvent);
        }
        Ok(())
    }

    pub(super) fn complete(
        &mut self,
        work: Work,
        result: Result<Inventory, Error>,
        now: u64,
    ) -> Result<(), Error> {
        self.check_work(work, now)?;
        self.work = None;
        let next = result.and_then(|inv| self.observe(work, &inv, now));
        if let Err(error) = next {
            self.failed(error, now);
        }
        next
    }

    // Re-plan after each observed effect. Delete only the precise extra instance,
    // including a resource created before a lost reply or cancellation.
    fn observe(&mut self, w: Work, inv: &Inventory, now: u64) -> Result<(), Error> {
        if !inv.matches(w) {
            return Err(Error::Observation);
        }
        inv.check_ownership(self.instance.route)?;
        if inv.path.is_some() {
            return Err(Error::Observation);
        }
        match w.operation {
            Operation::Inspect => {
                if self.adopted {
                    for r in inv.owned.iter().filter(|r| r.instance == w.instance) {
                        self.record(*r);
                    }
                    self.adopted = false;
                }
            }
            Operation::Stop | Operation::Release => {
                let r = w.target.ok_or(Error::Observation)?;
                if inv.owned.contains(&r) {
                    return Err(Error::Observation);
                }
                if r.instance.session == self.instance.session
                    && *self.slot(r.kind) == Some(r.instance.generation)
                {
                    *self.slot(r.kind) = None;
                }
            }
            Operation::Guard => {
                if !inv.guarded {
                    return Err(Error::Observation);
                }
            }
            Operation::Revoke => {
                if inv.lease.is_some() {
                    return Err(Error::Observation);
                }
                self.closing = true;
            }
            Operation::CloseDirect => {
                if inv.flows != 0 || inv.lease.is_some() {
                    return Err(Error::Observation);
                }
                self.closing = false;
                self.resources.direct_closures = self.resources.direct_closures.saturating_add(1);
            }
            Operation::Grant => {
                inv.check_grant_support()?;
                let lease = self.requested.take().ok_or(Error::InvalidGrant)?;
                if inv.lease != Some(lease)
                    || now >= lease.until
                    || !inv.guarded
                    || inv.flows != 0
                    || inv.owned.iter().any(|r| r.kind == Kind::Engine)
                {
                    return Err(Error::Observation);
                }
                self.permit = Some(lease);
                self.intent = Intent::Temporary {
                    group: lease.group,
                    until: lease.until,
                };
                self.settled();
                return Ok(());
            }
            Operation::Start | Operation::CreateTun | Operation::CreateDns => {
                let r = w.target.ok_or(Error::Observation)?;
                if !inv.owned.contains(&r) || !inv.guarded {
                    return Err(Error::Observation);
                }
                self.record(r);
            }
            Operation::Verify => (),
        }
        if inv.lease.is_some() {
            return self.issue(Operation::Revoke, None, inv.lease, now);
        }
        if inv.flows > 0 || self.closing {
            return self.issue(Operation::CloseDirect, None, inv.lease, now);
        }
        for k in [Kind::Engine, Kind::Tun, Kind::Dns] {
            if let Some(generation) = *self.slot(k) {
                let r = Resource {
                    kind: k,
                    instance: Instance {
                        generation,
                        ..self.instance
                    },
                };
                if !inv.owned.contains(&r) {
                    *self.slot(k) = None;
                    if self.intent == Intent::Connected && generation == self.instance.generation {
                        self.bump()?;
                    }
                }
            }
        }
        for r in &inv.owned {
            let engine = r.kind == Kind::Engine;
            if r.instance.session != self.instance.session
                || *self.slot(r.kind) != Some(r.instance.generation)
                || (engine && (self.intent != Intent::Connected || self.replace_engine))
            {
                return self.issue(
                    if engine {
                        Operation::Stop
                    } else {
                        Operation::Release
                    },
                    Some(*r),
                    None,
                    now,
                );
            }
        }
        self.replace_engine = false;
        if self.intent == Intent::Stopped && self.requested.is_none() {
            self.settled();
            return Ok(());
        }
        if !inv.guarded
            || (w.operation == Operation::Inspect && self.protection == Protection::Broken)
        {
            return self.issue(Operation::Guard, None, None, now);
        }
        if let Some(lease) = self.requested {
            if now >= lease.until {
                return Err(Error::InvalidGrant);
            }
            inv.check_grant_support()?;
            return self.issue(Operation::Grant, None, Some(lease), now);
        }
        if !inv.supports(Operation::Stop) || !inv.supports(Operation::Release) {
            return Err(Error::Unsupported);
        }
        for kind in [Kind::Tun, Kind::Dns, Kind::Engine] {
            if self.slot(kind).is_none() {
                return self.issue(
                    kind.create(),
                    Some(Resource {
                        kind,
                        instance: self.instance,
                    }),
                    None,
                    now,
                );
            }
        }
        if w.operation != Operation::Verify {
            return self.issue(Operation::Verify, None, None, now);
        }
        self.settled();
        self.await_probe(now);
        Ok(())
    }

    fn settled(&mut self) {
        self.error = None;
        self.debt = false;
    }

    pub(super) fn supersede_events(&mut self, now: u64) {
        if self.work.is_some() {
            self.failed(Error::Cancelled, now);
        }
        if let Recovery::Scheduled(mut timer) = self.recovery {
            let Some(next) = self.sequence.checked_add(1) else {
                self.exhaust();
                return;
            };
            self.sequence = next;
            timer.sequence = next;
            self.recovery = Recovery::Scheduled(timer);
        }
        if self.pending.take().is_some() {
            self.valid_until = None;
            self.await_probe(now);
        }
    }

    pub(super) fn recheck(&mut self, now: u64) -> Result<(), Error> {
        self.supersede_events(now);
        self.invalidate();
        self.protection = Protection::Unknown;
        if self.intent == Intent::Connected
            && !matches!(
                self.recovery,
                Recovery::Scheduled(_) | Recovery::NeedsConfig
            )
        {
            self.prepare(now)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod limits {
    use super::*;
    use crate::scenario::*;

    #[test]
    fn exhausted_revision_blocks_fresh_install_but_preserves_guard_revocation() {
        let mut c = Coordinator::deferred(profile()).unwrap();
        register_apps(&mut c).unwrap();
        let binding = Binding {
            group: Group::Tree(CHROME),
            generation: 1,
        };
        c.version.revision = u128::MAX;
        assert_eq!(
            c.request_guard(A, binding, Operation::Guard),
            Err(Error::Exhausted)
        );
        assert_eq!(c.guard(A, binding.group), Ok(None));
        c.request_guard(A, binding, Operation::Revoke).unwrap();
        let work = c.state(A).unwrap().work.unwrap();
        assert_eq!(work.operation, Operation::Revoke);
        assert_eq!(work.revision, u128::MAX);
    }

    #[test]
    fn exhausted_guard_serial_cancels_install_without_wrapping_or_touching_b() {
        let mut c = Coordinator::deferred(profile()).unwrap();
        register_apps(&mut c).unwrap();
        let binding = Binding {
            group: Group::Tree(CHROME),
            generation: u64::MAX,
        };
        let before = *c.state(B).unwrap();
        c.routes.get_mut(&A).unwrap().serial = u64::MAX - 1;
        c.request_guard(A, binding, Operation::Guard).unwrap();
        let last = c.state(A).unwrap().work.unwrap();
        assert_eq!(last.sequence, u64::MAX);
        assert_eq!(c.revoke(A), Err(Error::Exhausted));
        assert_eq!(
            c.complete(last, Err(Error::Cancelled)),
            Err(Error::StaleEvent)
        );
        let status = c.guard(A, binding.group).unwrap().unwrap();
        assert_eq!(status.evidence.state, GuardState::Unknown);
        assert_eq!(status.error, Some(Error::Exhausted));
        assert!(status.debt && status.work.is_none());
        assert_eq!(c.state(A).unwrap().serial, u64::MAX);
        assert_eq!(*c.state(B).unwrap(), before);
    }

    #[test]
    fn exhausted_probe_timer_work_and_generation_cannot_wrap() {
        for counter in 0..4 {
            let mut c = setup().unwrap();
            start_ready(&mut c, A).unwrap();
            start_ready(&mut c, B).unwrap();
            let s = c.routes.get_mut(&A).unwrap();
            match counter {
                0 => {
                    s.sequence = u64::MAX;
                    assert_eq!(c.begin_probe(A), Err(Error::Exhausted));
                }
                1 => {
                    s.sequence = u64::MAX;
                    s.fail(Fault::Path, 0);
                    assert!(c.timer(A).is_err());
                }
                2 => {
                    s.serial = u64::MAX;
                    assert_eq!(c.revoke(A), Err(Error::Exhausted));
                }
                _ => {
                    s.instance.generation = u64::MAX;
                    assert_eq!(c.revoke(A), Err(Error::Exhausted));
                }
            }
            let state = c.state(A).unwrap();
            assert_eq!(state.error, Some(Error::Exhausted));
            assert!(state.work.is_none() && state.debt);
            assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
            assert_eq!(c.decide(process(FIREFOX)), Decision::Via(B, Path::Tree));
        }
    }

    #[test]
    fn identity_source_failure_and_command_exhaustion_preserve_revocation() {
        for source in [&[][..], &[0; 16], &[1; 15]] {
            assert!(matches!(
                Coordinator::with_source(profile(), source),
                Err(Error::SessionExhausted)
            ));
        }
        let first = Coordinator::with_source(profile(), &[1; 16][..]).unwrap();
        let second = Coordinator::with_source(profile(), &[2; 16][..]).unwrap();
        assert_ne!(first.version(), second.version());
        let mut c = setup().unwrap();
        c.command(
            u64::MAX,
            c.version(),
            Action::AllowDirect(A, Group::Tree(CHROME), 20),
        )
        .unwrap();
        c.version.revision = u128::MAX;
        assert_eq!(
            c.decide(process(CHROME)),
            Decision::Direct(Direct::Temporary)
        );
        c.revoke(A).unwrap();
        assert_eq!(c.state(A).unwrap().resources.direct_closures, 1);
        assert_eq!(
            c.command(1, c.version(), Action::Connect(B)),
            Err(Error::Exhausted)
        );
        assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    }
}
