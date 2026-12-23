//! Group barriers share the route's serial, clock and single executor.
//! Keep per-group observations out of the Copy snapshot of transport state.
use super::*;
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardStatus {
    pub operation: Operation,
    /// Absent until dispatch. Retained after completion for attribution.
    pub work: Option<Work>,
    pub evidence: GuardEvidence,
    pub debt: bool,
    pub error: Option<Error>,
}

#[derive(Default)]
pub(super) struct Guards {
    groups: BTreeMap<Group, GuardStatus>,
    // At most one outstanding intent per group, including the active front.
    pending: VecDeque<Group>,
}

impl Guards {
    pub(super) fn status(&self, group: Group) -> Option<GuardStatus> {
        self.groups.get(&group).copied()
    }

    pub(super) fn plan(
        &mut self,
        route: &mut State,
        binding: Binding,
        operation: Operation,
    ) -> Result<(), Error> {
        let group = binding.group;
        let mut debt = operation != Operation::Guard;
        let mut pending = false;
        if let Some(old) = self.status(group) {
            let previous = old.evidence.binding;
            pending = old.pending();
            if binding.generation < previous.generation {
                return Err(Error::StaleEvent);
            }
            if binding != previous {
                if pending || old.debt || !old.evidence.effects.complete() {
                    return Err(Error::WrongState);
                }
            } else {
                if old.operation == operation
                    && (pending || (!old.debt && operation != Operation::Inspect))
                {
                    return Ok(());
                }
                if pending && operation != Operation::Revoke {
                    return Err(Error::Busy);
                }
                if old.debt && operation == Operation::Guard {
                    return Err(Error::WrongState);
                }
                debt = old.debt || operation == Operation::Revoke;
            }
        }
        if !pending {
            self.pending.push_back(group);
        } else if self.pending.front() == Some(&group) {
            // Revoke supersedes this group's work in place, never a neighbor's.
            route.work = None;
        }
        self.groups
            .insert(group, GuardStatus::requested(binding, operation, debt));
        Ok(())
    }

    pub(super) fn revoke_all(&mut self, route: &mut State) -> Result<(), Error> {
        let bindings: Vec<_> = self.groups.values().map(|s| s.evidence.binding).collect();
        for binding in bindings {
            self.plan(route, binding, Operation::Revoke)?;
        }
        Ok(())
    }

    pub(super) fn recheck(&mut self, route: &mut State) {
        route.work = None;
        self.pending.clear();
        for (&group, status) in &mut self.groups {
            self.pending.push_back(group);
            *status = GuardStatus::requested(status.evidence.binding, Operation::Inspect, true);
        }
    }

    pub(super) fn dispatch(
        &mut self,
        route: &mut State,
        version: &mut Version,
        now: u64,
    ) -> Result<(), Error> {
        let mut result = Ok(());
        while route.work.is_none() {
            let Some(group) = self.pending.front() else {
                break;
            };
            let status = self.groups.get_mut(group).expect("registered guard");
            // The last revision may have been consumed while this group waited.
            let exhausted = version.revision == u128::MAX && status.operation == Operation::Guard;
            Coordinator::invalidate_commands(version, route);
            let issued = if exhausted {
                Err(Error::Exhausted)
            } else {
                route.request_guard(status.evidence.binding, status.operation, now)
            };
            match issued {
                Ok(()) => {
                    status.work = route.work;
                    status.evidence.state = match status.operation {
                        Operation::Guard => GuardState::Installing,
                        Operation::Inspect => GuardState::Inspecting,
                        Operation::Revoke => GuardState::Revoking,
                        _ => unreachable!("validated guard operation"),
                    };
                }
                Err(error) => {
                    status.failed(error);
                    self.pending.pop_front();
                    result = Err(error);
                }
            }
        }
        // Policy readback for one group is never route protection. A success
        // on one binding cannot discharge another binding's cleanup debt.
        route.debt = self.groups.values().any(|s| s.debt);
        route.error = self.groups.values().find_map(|s| s.error);
        result
    }

    pub(super) fn complete(
        &mut self,
        route: &mut State,
        version: &mut Version,
        work: Work,
        report: Result<Inventory, Error>,
        now: u64,
    ) -> Result<(), Error> {
        route.check_work(work, now)?;
        let group = work.binding.ok_or(Error::StaleEvent)?.group;
        let status = self.groups.get_mut(&group).ok_or(Error::StaleEvent)?;
        if status.work != Some(work) {
            return Err(Error::StaleEvent);
        }
        let observation = report
            .and_then(|inv| inv.guard_evidence(work))
            .and_then(|e| e.observed(status.debt));
        let result = match observation {
            Ok(evidence) => {
                status.evidence = evidence;
                status.debt = evidence.state != GuardState::Confirmed;
                status.error = status.debt.then_some(Error::Observation);
                Ok(())
            }
            Err(error) => {
                status.failed(error);
                Err(error)
            }
        };
        let failed = status.debt;
        self.finish(route, version, now, failed);
        result
    }

    pub(super) fn expire(&mut self, route: &mut State, version: &mut Version, now: u64) {
        if let Some(work) = route.work.filter(|w| u128::from(now) >= w.deadline) {
            let group = work.binding.expect("active barrier").group;
            self.groups
                .get_mut(&group)
                .expect("registered guard")
                .failed(Error::Timeout);
            self.finish(route, version, now, true);
        }
    }

    fn finish(&mut self, route: &mut State, version: &mut Version, now: u64, failed: bool) {
        route.work = None;
        self.pending.pop_front();
        if failed && self.pending.is_empty() {
            Coordinator::invalidate_commands(version, route);
        }
        // A dispatch error belongs to the next group and is visible in its status.
        let _ = self.dispatch(route, version, now);
    }
}

impl GuardStatus {
    fn requested(binding: Binding, operation: Operation, debt: bool) -> Self {
        Self {
            operation,
            work: None,
            evidence: GuardEvidence::policy(binding, GuardState::Requested),
            debt,
            error: None,
        }
    }

    fn pending(self) -> bool {
        matches!(
            self.evidence.state,
            GuardState::Requested
                | GuardState::Installing
                | GuardState::Revoking
                | GuardState::Inspecting
        )
    }

    fn failed(&mut self, error: Error) {
        self.evidence.state = GuardState::Unknown;
        self.error = Some(error);
        self.debt = true;
    }
}
