//! One Guard executor per deferred route. No transport or permission grants.
mod command;
mod linux;
mod readback;

use crate::{
    Observation, Outcome, Presence, RegistryError, ResourceId, ResourceInventory, ResourceKind,
    ResourceOwner, Source,
};
pub use command::DisposableGuest;
use guardian::{
    adapters::{Inventory, Work},
    domain::{Error, Group, Operation, RouteId},
    guard::{Binding, GuardEvidence, GuardState},
    runtime::{Adapter, Context, GuardStatus},
};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Guest,
    Conflict,
    Unverified,
    Busy,
    Io(std::io::ErrorKind),
    Command(&'static str, Option<i32>),
    InvalidReadback,
    TooLarge,
    Cancelled,
    Timeout,
    Registry(RegistryError),
}
impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind())
    }
}
impl From<RegistryError> for Failure {
    fn from(e: RegistryError) -> Self {
        Self::Registry(e)
    }
}

type Result<T> = std::result::Result<T, Failure>;

/// Physical observations. Absence of the name does not imply destruction
/// of the namespace, sockets or any other references.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Readback {
    pub namespace: Option<String>,
    pub identity: Option<(u64, u64)>,
    pub named: Option<bool>,
    pub policy: Option<bool>,
    pub loopback_only: Option<bool>,
    pub tcp_drops: Option<u64>,
    pub udp_drops: Option<u64>,
    pub verified_owner: bool,
    pub resumed: bool,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub work: Work,
    pub id: ResourceId,
    pub observed: Readback,
    pub failure: Option<Failure>,
    pub status: Option<GuardStatus>,
    pub outcome: Outcome,
    pub debt: bool,
}

#[derive(Clone, Default)]
pub struct GuardReports {
    // One inventory per route, including flows. Never hold this lock
    // across a system call, a Service operation or publication of a report.
    resources: Arc<Mutex<ResourceInventory>>,
    latest: Arc<Mutex<BTreeMap<Group, Report>>>,
    route: Option<RouteId>,
    // Admission is bounded even when a request fails before inventory registration.
    remaining: Arc<AtomicUsize>,
}
impl GuardReports {
    pub(crate) fn inventory(&self) -> Result<std::sync::MutexGuard<'_, ResourceInventory>> {
        self.resources.lock().map_err(|_| Failure::Unverified)
    }

    pub(crate) fn admit_tree(&self, route: RouteId) -> bool {
        self.route == Some(route)
            && self
                .remaining
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok()
    }

    pub fn latest(&self, group: Group) -> Option<Report> {
        self.latest.lock().ok()?.get(&group).cloned()
    }
}

trait Driver: Send {
    fn perform(&mut self, work: Work, ctx: &Context<'_>, observed: &mut Readback) -> Result<()>;
}

pub(crate) const DEFAULT_LIMIT: usize = 256;

pub struct LinuxGuard {
    route: RouteId,
    driver: Box<dyn Driver>,
    reports: GuardReports,
    pending: Option<Report>,
    limit: usize,
}

impl LinuxGuard {
    /// A fresh controller cannot acquire a predecessor's resources by name.
    pub fn new(route: RouteId, guest: DisposableGuest) -> Self {
        Self::with_driver(route, Box::new(linux::System::new(guest, None)))
    }

    /// Explicitly request inspection and eventual removal of one handed-off
    /// namespace. Requires a locked, boot-local, root-owned creation receipt.
    pub fn resume(route: RouteId, guest: DisposableGuest, binding: Binding) -> Self {
        Self::with_driver(route, Box::new(linux::System::new(guest, Some(binding))))
    }

    fn with_driver(route: RouteId, driver: Box<dyn Driver>) -> Self {
        Self {
            route,
            driver,
            reports: GuardReports {
                route: Some(route),
                remaining: Arc::new(AtomicUsize::new(DEFAULT_LIMIT)),
                ..GuardReports::default()
            },
            pending: None,
            limit: DEFAULT_LIMIT,
        }
    }
    /// A budget per route and session. Includes unresolved cleanup debt.
    pub fn with_group_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self.reports.remaining.store(limit, Ordering::Relaxed);
        self
    }
    pub fn reports(&self) -> GuardReports {
        self.reports.clone()
    }

    fn reserve(&mut self, work: Work, now: u64) -> Result<ResourceId> {
        let binding = work.binding.ok_or(Failure::Unverified)?;
        if work.instance.route != self.route
            || !matches!(binding.group, Group::Tree(_))
            || !matches!(
                work.operation,
                Operation::Guard | Operation::Inspect | Operation::Revoke
            )
            || work.target.is_some()
            || work.lease.is_some()
            || work.sequence == 0
        {
            return Err(Failure::Unverified);
        }
        if u128::from(now) >= work.deadline {
            return Err(Failure::Timeout);
        }
        let mut resources = self.reports.inventory()?;
        if let Some(old) = self.pending.take() {
            resources.mark_lost(old.id, old.work)?;
        }
        let current = resources
            .for_group(binding.group)
            .find(|r| r.kind == ResourceKind::GuardPolicy)
            .map(|r| r.id);
        let id = match current {
            Some(id) => id,
            None => {
                if resources
                    .records
                    .values()
                    .filter(|r| r.kind == ResourceKind::GuardPolicy)
                    .count()
                    >= self.limit
                {
                    return Err(RegistryError::Exhausted.into());
                }
                let id = resources.next_id()?;
                resources.register(id, ResourceKind::GuardPolicy, work.into())?;
                id
            }
        };
        resources.begin(id, work, now)?;
        Ok(id)
    }

    fn finish(&mut self, work: Work, status: Option<GuardStatus>, now: u64) -> Result<()> {
        if self.pending.as_ref().is_none_or(|p| p.work != work) {
            return Err(Failure::Unverified);
        }
        let mut report = self.pending.take().ok_or(Failure::Unverified)?;
        let binding = work.binding.ok_or(Failure::Unverified)?;
        let obs = &report.observed;
        report.status = status;
        let mut resources = self.reports.inventory()?;
        if status.is_none() {
            resources.mark_lost(report.id, work)?;
            report.outcome = Outcome::Stale;
        } else {
            let presence = match obs.named {
                Some(false) => Presence::Absent,
                Some(true) if obs.policy == Some(true) => Presence::Present,
                _ => Presence::Unknown,
            };
            let observation = Observation {
                work,
                id: report.id,
                kind: ResourceKind::GuardPolicy,
                owner: obs.verified_owner.then_some(ResourceOwner::from(work)),
                source: Source::Readback,
                complete: report.failure.is_none() && presence != Presence::Unknown,
                presence,
                guard: status,
            };
            report.outcome = resources.apply(&observation, now).outcome;
            if matches!(report.outcome, Outcome::Stale | Outcome::FinishPrevious) {
                resources.mark_lost(report.id, work)?;
            }
        }
        report.debt = resources.get(report.id).is_none_or(|r| r.debt);
        drop(resources);
        self.reports
            .latest
            .lock()
            .map_err(|_| Failure::Unverified)?
            .insert(binding.group, report);
        Ok(())
    }
}

impl Adapter for LinuxGuard {
    fn execute(&mut self, work: Work, ctx: &Context<'_>) -> std::result::Result<Inventory, Error> {
        if ctx.cancelled() {
            return Err(Error::Cancelled);
        }
        let id = self.reserve(work, ctx.now()).map_err(|e| match e {
            Failure::Timeout => Error::Timeout,
            Failure::Registry(RegistryError::Stale) => Error::StaleEvent,
            Failure::Registry(RegistryError::Exhausted) => Error::Exhausted,
            _ => Error::UnknownOwner,
        })?;
        let binding = work.binding.ok_or(Error::Unsupported)?;
        self.pending = Some(Report {
            work,
            id,
            observed: Readback::default(),
            failure: None,
            status: None,
            outcome: Outcome::Recheck,
            debt: true,
        });
        let report = self.pending.as_mut().ok_or(Error::Executor)?;
        let obs = &mut report.observed;
        report.failure = self.driver.perform(work, ctx, obs).err();
        // Keep policy and path observations independent. Packet probes run
        // outside this Work, so none of the four revocation bits is inferred.
        let state = match report.failure {
            Some(Failure::Conflict | Failure::Unverified | Failure::Guest) => GuardState::Unknown,
            _ if work.operation == Operation::Revoke && obs.named == Some(true) => {
                GuardState::CleanupIncomplete
            }
            None if obs.verified_owner
                && obs.identity.is_some()
                && obs.loopback_only.is_some()
                && obs.named == Some(true)
                && obs.policy == Some(true)
                && obs.tcp_drops.is_some()
                && obs.udp_drops.is_some() =>
            {
                GuardState::Confirmed
            }
            _ if obs.verified_owner => GuardState::Partial,
            _ => GuardState::Unknown,
        };
        Inventory::guard_report(work, GuardEvidence::policy(binding, state))
    }
    fn guard_completed(&mut self, work: Work, status: Option<GuardStatus>, now: u64) {
        let _ = self.finish(work, status, now);
    }
}

#[cfg(test)]
mod tests;
