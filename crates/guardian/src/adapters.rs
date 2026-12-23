//! Deferred work, adapter reports and synthetic effects. One inventory belongs to one route executor.
//! Ownership is checked where the effect runs, not just when its reply arrives.
use crate::domain::*;
use crate::guard::{Binding, GuardEvidence};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Engine,
    Tun,
    Dns,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Resource {
    pub instance: Instance,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub instance: Instance,
    pub group: Group,
    pub until: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Work {
    pub binding: Option<Binding>,
    pub instance: Instance,
    pub operation: Operation,
    pub target: Option<Resource>,
    pub lease: Option<Lease>,
    pub sequence: u64,
    pub revision: u128,
    pub deadline: u128,
}

#[derive(Clone, Debug, Default)]
pub struct Inventory {
    pub(crate) path: Option<(Work, GuardEvidence)>,
    pub(crate) owner: Option<(u128, RouteId)>,
    pub(crate) serial: u64,
    pub guarded: bool,
    pub owned: BTreeSet<Resource>,
    pub foreign: BTreeSet<Resource>,
    pub unknown: bool,
    pub lease: Option<Lease>,
    pub flows: usize,
    // Revocation stops new opens. Existing flows retain their original limit
    // even if CloseDirect fails or a different controller takes over.
    pub(crate) flow_until: Option<u64>,
    pub missing: Option<Operation>,
}

impl Inventory {
    /// Isolated barrier responses are never a full route inventory.
    pub fn guard_report(work: Work, evidence: GuardEvidence) -> Result<Self, Error> {
        if !GuardEvidence::supports(work.operation)
            || work.binding != Some(evidence.binding)
            || evidence.binding.generation == 0
            || work.instance.generation == 0
            || work.sequence == 0
            || work.target.is_some()
            || work.lease.is_some()
        {
            return Err(Error::Observation);
        }
        Ok(Self {
            owner: Some((work.instance.session, work.instance.route)),
            serial: work.sequence,
            path: Some((work, evidence)),
            ..Self::default()
        })
    }

    pub(crate) fn guard_evidence(&self, work: Work) -> Result<GuardEvidence, Error> {
        let (_, report) = self.path.ok_or(Error::Observation)?;
        self.check_ownership(work.instance.route)?;
        if !self.matches(work)
            || work.binding != Some(report.binding)
            || self.guarded
            || self.lease.is_some()
            || self.flows != 0
            || self.flow_until.is_some()
            || !self.owned.is_empty()
            || !self.foreign.is_empty()
            || self.missing.is_some()
        {
            return Err(Error::Observation);
        }
        Ok(report)
    }

    pub(crate) fn check_ownership(&self, route: RouteId) -> Result<(), Error> {
        if self.unknown
            || !self.owned.is_disjoint(&self.foreign)
            || self.owned.iter().any(|r| r.instance.route != route)
        {
            return Err(Error::UnknownOwner);
        }
        Ok(())
    }

    pub fn supports(&self, op: Operation) -> bool {
        self.missing != Some(op)
    }

    pub(crate) fn check_grant_support(&self) -> Result<(), Error> {
        if [Operation::Grant, Operation::Revoke, Operation::CloseDirect]
            .into_iter()
            .all(|op| self.supports(op))
        {
            Ok(())
        } else {
            Err(Error::Unsupported)
        }
    }

    /// Lease enforcement also works in the surviving adapter without a controller.
    pub fn expire(&mut self, now: u64) {
        let expired = self.lease.is_some_and(|l| now >= l.until);
        if expired {
            self.lease = None;
        }
        if expired || self.flow_until.is_some_and(|until| now >= until) {
            self.flows = 0;
            self.flow_until = None;
        }
    }

    pub fn open(&mut self, permit: Lease, now: u64) -> Result<(), Error> {
        if self.path.is_some() {
            return Err(Error::Unsupported);
        }
        self.expire(now);
        if self.lease != Some(permit) || !self.guarded || self.unknown {
            return Err(Error::InvalidGrant);
        }
        self.check_ownership(permit.instance.route)?;
        self.check_grant_support()?;
        self.flows = self.flows.checked_add(1).ok_or(Error::Exhausted)?;
        self.flow_until = Some(permit.until);
        Ok(())
    }

    /// The supervisor has verified the exact surviving instances out of band.
    /// The physical worker stays alive. Its control identity changes atomically.
    pub fn takeover(
        &mut self,
        previous: Instance,
        next: Instance,
        survivors: &[Resource],
    ) -> Result<(), Error> {
        if self.path.is_some() {
            return Err(Error::Unsupported);
        }
        self.check_ownership(previous.route)?;
        if previous.route != next.route
            || previous.session == next.session
            || self.owner != Some((previous.session, previous.route))
            || next.generation != 1
        {
            return Err(Error::UnknownOwner);
        }
        let mut rebound = BTreeSet::new();
        for r in survivors {
            if !self.owned.contains(r)
                || r.instance.session != previous.session
                || r.instance.route != previous.route
                || !rebound.insert(Resource {
                    instance: next,
                    kind: r.kind,
                })
            {
                return Err(Error::Observation);
            }
        }
        if !rebound.is_disjoint(&self.foreign) || !rebound.is_disjoint(&self.owned) {
            return Err(Error::UnknownOwner);
        }
        // Other owned resources remain addressable for explicit compensation.
        self.owned.retain(|r| !survivors.contains(r));
        self.owned.extend(rebound);
        self.lease = None;
        self.owner = Some((next.session, next.route));
        self.serial = 0;
        Ok(())
    }

    pub fn apply(&mut self, work: Work, now: u64) -> Result<Self, Error> {
        if work.binding.is_some() || self.path.is_some() {
            return Err(Error::Unsupported);
        }
        let Work {
            instance,
            operation,
            target,
            lease,
            ..
        } = work;
        let owner = (instance.session, instance.route);
        let claiming = self.owner.is_none() && operation == Operation::Inspect;
        if (!claiming && self.owner != Some(owner)) || work.sequence <= self.serial {
            return Err(Error::StaleEvent);
        }
        // Fence older effects even on failure, but never let a failed
        // first inspection reserve an unclaimed adapter.
        if !claiming {
            self.serial = work.sequence;
        }
        if u128::from(now) >= work.deadline {
            return Err(Error::Timeout);
        }
        if !self.supports(operation) {
            return Err(Error::Unsupported);
        }
        self.check_ownership(instance.route)?;
        if claiming {
            self.owner = Some(owner);
            self.serial = work.sequence;
        }
        match operation {
            Operation::Inspect => (),
            Operation::Guard => self.guarded = true,
            Operation::Stop | Operation::Release => {
                let r = target.ok_or(Error::Observation)?;
                if (r.kind == Kind::Engine) != (operation == Operation::Stop)
                    || self.foreign.contains(&r)
                    || r.instance.route != instance.route
                {
                    return Err(Error::UnknownOwner);
                }
                self.owned.remove(&r);
            }
            Operation::Revoke => {
                // Independent expiry may have won the race with Revoke.
                if self.lease.is_some() && self.lease != lease {
                    return Err(Error::StaleEvent);
                }
                self.lease = None;
            }
            Operation::CloseDirect => {
                if self.lease.is_some() && lease != self.lease {
                    return Err(Error::StaleEvent);
                }
                self.lease = None;
                self.flows = 0;
                self.flow_until = None;
            }
            Operation::Grant => {
                self.check_grant_support()?;
                let permit = lease.ok_or(Error::InvalidGrant)?;
                if !self.guarded
                    || self.flows != 0
                    || self.lease.is_some()
                    || permit.instance != instance
                    || now >= permit.until
                    || self.owned.iter().any(|r| r.kind == Kind::Engine)
                {
                    return Err(Error::InvalidGrant);
                }
                self.lease = Some(permit);
            }
            Operation::Verify => {
                if !self.guarded
                    || self.flows != 0
                    || self.lease.is_some()
                    || ![Kind::Engine, Kind::Tun, Kind::Dns]
                        .iter()
                        .all(|k| self.owned.iter().any(|r| r.kind == *k))
                {
                    return Err(Error::Observation);
                }
            }
            Operation::Start | Operation::CreateTun | Operation::CreateDns => {
                let r = target.ok_or(Error::Observation)?;
                if !self.guarded
                    || r.instance != instance
                    || self.owned.iter().any(|x| x.kind == r.kind)
                    || self.foreign.contains(&r)
                    || operation != r.kind.create()
                {
                    return Err(Error::Observation);
                }
                self.owned.insert(r);
            }
        }
        Ok(self.clone())
    }

    pub(crate) fn matches(&self, work: Work) -> bool {
        self.owner == Some((work.instance.session, work.instance.route))
            && self.serial == work.sequence
    }
}

impl Kind {
    pub(crate) fn create(self) -> Operation {
        match self {
            Self::Engine => Operation::Start,
            Self::Tun => Operation::CreateTun,
            Self::Dns => Operation::CreateDns,
        }
    }
}

#[derive(Default)]
pub struct ModelEngine(Option<(RouteId, Operation)>);
#[derive(Default)]
pub struct ModelNetwork(Option<(RouteId, Operation)>);

impl ModelEngine {
    pub fn failing(route: RouteId, op: Option<Operation>) -> Self {
        Self(op.map(|o| (route, o)))
    }
}
impl ModelNetwork {
    pub fn failing(route: RouteId, op: Option<Operation>) -> Self {
        Self(op.map(|o| (route, o)))
    }
}

/// Only this in-memory adapter may run inline. All I/O uses deferred work.
pub(crate) struct Model {
    inventory: BTreeMap<RouteId, Inventory>,
    failures: [Option<(RouteId, Operation)>; 2],
}
impl Model {
    pub fn new(engine: ModelEngine, network: ModelNetwork) -> Self {
        Self {
            inventory: BTreeMap::new(),
            failures: [engine.0, network.0],
        }
    }
    pub fn execute(&mut self, work: Work, now: u64) -> Result<Inventory, Error> {
        let route = work.instance.route;
        let index = usize::from(!matches!(
            work.operation,
            Operation::Start | Operation::Stop
        ));
        if self.failures[index] == Some((route, work.operation)) {
            self.failures[index] = None;
            return Err(Error::Adapter(work.operation));
        }
        self.inventory.entry(route).or_default().apply(work, now)
    }
}
