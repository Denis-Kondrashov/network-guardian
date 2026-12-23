//! Evaluate one observation against one active operation. No side effects
//! outside the registry and no inferences from omitted resources.
use crate::{Confirmation, Lifecycle, ResourceId, ResourceInventory, ResourceKind, ResourceOwner};
use guardian::{
    adapters::Work,
    guard::{GuardEvidence, GuardState, RevocationResult},
    runtime::GuardStatus,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Presence {
    Present,
    Absent,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Readback,
    CommandReply,
    RecoveryRecord,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub id: ResourceId,
    pub kind: ResourceKind,
    pub work: Work,
    /// For explicit absence this identifies the exact scope that was searched.
    pub owner: Option<ResourceOwner>,
    pub source: Source,
    pub complete: bool,
    pub presence: Presence,
    /// A completed core status is required for resources of a binding.
    pub guard: Option<GuardStatus>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Matches,
    Missing,
    UnknownResource,
    UnknownOwner,
    OwnerConflict,
    IdentityConflict,
    Stale,
    Incomplete,
    Recheck,
    FinishPrevious,
    CleanupRequired,
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    pub outcome: Outcome,
    /// None if the old or the new presence cannot be established.
    pub changed: Option<bool>,
    pub guard: Option<GuardEvidence>,
}

impl Plan {
    fn unresolved(outcome: Outcome) -> Self {
        Self {
            outcome,
            changed: None,
            guard: None,
        }
    }
}

impl Observation {
    fn check_guard(&self, needs_full: bool) -> Result<Option<GuardEvidence>, Plan> {
        use Outcome::*;
        match (self.work.binding, self.guard) {
            (None, None) => Ok(None),
            (Some(_), Some(status)) => {
                let evidence = status.evidence;
                let effects = evidence.effects;
                if matches!(
                    evidence.state,
                    GuardState::Installing
                        | GuardState::Revoking
                        | GuardState::Inspecting
                        | GuardState::Requested
                ) {
                    return Err(Plan::unresolved(FinishPrevious));
                }
                if evidence.state == GuardState::Confirmed
                    && (status.debt
                        || status.error.is_some()
                        || (effects != RevocationResult::default() && !effects.complete()))
                {
                    return Err(Plan::unresolved(Recheck));
                }
                // Never promote a failed or partial core result. The same read
                // must account for all four effects before retirement.
                if evidence.state != GuardState::Confirmed || (needs_full && !effects.complete()) {
                    let outcome = match evidence.state {
                        GuardState::Partial => Incomplete,
                        GuardState::Violation | GuardState::CleanupIncomplete => CleanupRequired,
                        _ => Recheck,
                    };
                    return Err(Plan {
                        outcome,
                        changed: None,
                        guard: Some(evidence),
                    });
                }
                Ok(Some(evidence))
            }
            (Some(_), None) => Err(Plan::unresolved(Recheck)),
            (None, Some(_)) => Err(Plan::unresolved(IdentityConflict)),
        }
    }
}

impl ResourceInventory {
    /// Pure comparison. A different Work cannot consume the active operation.
    pub fn reconcile(&self, obs: &Observation, now: u64) -> Plan {
        use Outcome::*;
        let Some(r) = self.get(obs.id) else {
            return Plan::unresolved(UnknownResource);
        };
        let Some(work) = r.work else {
            return Plan::unresolved(Recheck);
        };
        if r.lifecycle != Lifecycle::Pending || self.superseded(r.kind, work) {
            return Plan::unresolved(Stale);
        }
        if work != obs.work {
            return Plan::unresolved(
                if obs.work.instance == work.instance
                    && obs.work.binding == work.binding
                    && obs.work.sequence > work.sequence
                    && obs.work.revision >= work.revision
                {
                    FinishPrevious
                } else {
                    Stale
                },
            );
        }
        // Correlate both envelopes before accepting even negative information.
        if let (Some(binding), Some(status)) = (work.binding, obs.guard) {
            if status.work != Some(work)
                || status.operation != work.operation
                || status.evidence.binding != binding
            {
                return Plan::unresolved(Stale);
            }
        }
        if u128::from(now) >= work.deadline {
            return Plan::unresolved(Expired);
        }
        if obs.kind != r.kind {
            return Plan::unresolved(IdentityConflict);
        }
        match obs.owner {
            None => return Plan::unresolved(UnknownOwner),
            Some(owner) if owner != r.owner => return Plan::unresolved(OwnerConflict),
            _ => (),
        }
        if !obs.complete {
            return Plan::unresolved(Incomplete);
        }
        if obs.source != Source::Readback || obs.presence == Presence::Unknown {
            return Plan::unresolved(Recheck);
        }

        let guard = match obs.check_guard(r.debt || r.expected == Presence::Absent) {
            Ok(guard) => guard,
            Err(plan) => return plan,
        };
        let outcome = if r.expected == obs.presence {
            Matches
        } else if obs.presence == Presence::Absent {
            Missing
        } else {
            CleanupRequired
        };
        Plan {
            outcome,
            changed: r.confirmed.map(|old| old.presence != obs.presence),
            guard,
        }
    }

    /// Commit only the result of a fresh comparison, never an old plan.
    pub fn apply(&mut self, obs: &Observation, now: u64) -> Plan {
        use Outcome::*;
        let plan = self.reconcile(obs, now);
        if matches!(plan.outcome, Stale | FinishPrevious | UnknownResource) {
            return plan;
        }
        let Some(r) = self.records.get_mut(&obs.id) else {
            return plan;
        };
        if r.lifecycle != Lifecycle::Pending {
            return plan;
        }
        r.source = Some(obs.source);
        r.guard = plan.guard;
        r.debt = plan.outcome != Matches;
        r.lifecycle = match plan.outcome {
            Matches if obs.presence == Presence::Present => Lifecycle::Present,
            Matches => Lifecycle::Absent,
            Incomplete => Lifecycle::Partial,
            CleanupRequired => Lifecycle::CleanupIncomplete,
            _ => Lifecycle::Unknown,
        };
        if matches!(plan.outcome, Matches | Missing) {
            r.confirmed = Some(Confirmation {
                work: obs.work,
                source: obs.source,
                presence: obs.presence,
            });
        }
        plan
    }
}
