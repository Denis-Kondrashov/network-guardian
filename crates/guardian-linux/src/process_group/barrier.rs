use super::*;
use crate::Outcome;

fn attributed(
    work: Work,
    instance: Instance,
    binding: Binding,
    operation: Operation,
) -> Result<()> {
    if work.instance != instance
        || work.binding != Some(binding)
        || work.operation != operation
        || work.sequence == 0
        || work.lease.is_some()
        || work.target.is_some()
    {
        return Err(GroupError::Stale);
    }
    Ok(())
}

// Several gates can be reserved before the route's first dispatch.
// Only a pristine reservation may follow the initial 0 -> 1 transition.
fn activation(mut expected: Instance, actual: Instance, pristine: bool) -> Result<Instance> {
    if pristine && expected.generation == 0 && actual.generation == 1 {
        expected.generation = 1;
    }
    if expected == actual {
        Ok(actual)
    } else {
        Err(GroupError::Stale)
    }
}

impl ManagedProcessGroup<'_> {
    pub(super) fn check_reservation(&mut self) -> Result<()> {
        let s = &mut self.snapshot;
        s.instance = activation(
            s.instance,
            self.service.state(s.instance.route)?.instance,
            !self.guard_requested && s.work.is_none(),
        )?;
        Ok(())
    }

    pub(super) fn check_session(&self) -> Result<()> {
        let expected = self.snapshot.instance;
        if self.service.state(expected.route)?.instance != expected {
            return Err(GroupError::Stale);
        }
        Ok(())
    }

    pub(super) fn check_current(&self) -> Result<()> {
        self.check_session()?;
        let s = &self.snapshot;
        let status = self
            .service
            .guard(s.instance.route, s.binding.group)?
            .ok_or(GroupError::Stale)?;
        if status.work != s.work
            || status.evidence.binding != s.binding
            || status.debt
            || status.error.is_some()
            || status.evidence.state != GuardState::Confirmed
        {
            return Err(GroupError::Stale);
        }
        Ok(())
    }

    fn request(&mut self, op: Operation) -> Result<Report> {
        self.check_reservation()?;
        if op == Operation::Inspect {
            self.check_current()?;
        }
        let s = &mut self.snapshot;
        let b = s.binding;
        let route = s.instance.route;
        if op == Operation::Revoke {
            let status = self
                .service
                .guard(route, b.group)?
                .ok_or(GroupError::Stale)?;
            if s.work.is_none() || status.work != s.work || status.evidence.binding != b {
                s.guard_debt = true;
                return Err(GroupError::Stale);
            }
        }
        self.service.request_guard(route, b, op)?;
        self.guard_requested = true;
        s.guard_debt = true;
        s.instance = activation(
            s.instance,
            self.service.state(route)?.instance,
            op == Operation::Guard && s.work.is_none(),
        )?;
        let end = Instant::now() + Duration::from_secs(6);
        loop {
            let status = self
                .service
                .guard(route, b.group)?
                .ok_or(GroupError::Unknown)?;
            if status.operation != op || status.evidence.binding != b {
                return Err(GroupError::Stale);
            }
            if let Some(work) = status.work {
                attributed(work, s.instance, b, op)?;
                if s.work.is_some_and(|w| work.sequence <= w.sequence) {
                    return Err(GroupError::Stale);
                }
                if let Some(report) = self
                    .reports
                    .latest(b.group)
                    .filter(|r| r.work == work && r.status == Some(status))
                {
                    s.work = Some(work);
                    s.guard_debt = status.debt || report.debt;
                    if let Some(error) = report.failure {
                        return Err(error.into());
                    }
                    return Ok(report);
                }
            }
            if let Some(e) = status.error.filter(|e| *e != Error::Observation) {
                return Err(e.into());
            }
            if Instant::now() >= end {
                return Err(GroupError::Timeout);
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    pub(super) fn confirm(&mut self, op: Operation) -> Result<File> {
        let report = self.request(op)?;
        self.check_current()?;
        let obs = report.observed;
        let net = obs.identity.ok_or(GroupError::Unknown)?;
        if report.outcome != Outcome::Matches
            || report.debt
            || obs.resumed
            || !obs.verified_owner
            || obs.named != Some(true)
            || obs.policy != Some(true)
            || obs.loopback_only != Some(true)
            || self
                .snapshot
                .network
                .is_some_and(|previous| previous != net)
        {
            return Err(GroupError::Conflict);
        }
        let name = obs.namespace.ok_or(GroupError::Unknown)?;
        let pin = File::open(format!("/run/netns/{name}"))?;
        let m = pin.metadata()?;
        if (m.dev(), m.ino()) != net || identity("/proc/self/ns/net")? == net {
            return Err(GroupError::Conflict);
        }
        self.snapshot.network = Some(net);
        Ok(pin)
    }

    pub(super) fn release(&mut self) -> Result<()> {
        let report = self.request(Operation::Revoke)?;
        self.check_session()?;
        if self
            .service
            .guard(self.snapshot.instance.route, self.snapshot.binding.group)?
            != report.status
            || !report.observed.verified_owner
            || report.observed.identity != self.snapshot.network
            || report.observed.named != Some(false)
            || report.observed.identity.is_none()
        {
            return Err(GroupError::Cleanup);
        }
        // No claim about the last network reference. Keep actual core debt.
        self.guard_requested = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian::{runtime::Coordinator, scenario::*};

    fn request() -> Work {
        let mut c = Coordinator::deferred(profile()).unwrap();
        register_apps(&mut c).unwrap();
        let b = Binding {
            group: Group::Tree(IDE),
            generation: 2,
        };
        c.request_guard(A, b, Operation::Guard).unwrap();
        c.state(A).unwrap().work.unwrap()
    }
    #[test]
    fn another_control_session_cannot_supply_evidence() {
        let w = request();
        assert_eq!(
            attributed(request(), w.instance, w.binding.unwrap(), w.operation),
            Err(GroupError::Stale)
        );
    }
    #[test]
    fn both_generations_and_full_root_identity_are_required() {
        let w = request();
        let valid = |candidate| attributed(candidate, w.instance, w.binding.unwrap(), w.operation);
        assert_eq!(valid(w), Ok(()));
        let mut other = w;
        other.instance.generation += 1;
        assert_eq!(valid(other), Err(GroupError::Stale));
        let mut other = w;
        other.binding.as_mut().unwrap().generation += 1;
        assert_eq!(valid(other), Err(GroupError::Stale));
        let mut other = w;
        other.binding.as_mut().unwrap().group = Group::Tree(ProcessId { launch: 80, ..IDE });
        assert_eq!(valid(other), Err(GroupError::Stale));
    }

    #[test]
    fn first_activation_is_the_only_allowed_change_for_a_waiting_gate() {
        let w = request();
        let mut initial = w.instance;
        initial.generation = 0;
        assert_eq!(activation(initial, w.instance, true), Ok(w.instance));
        assert_eq!(
            activation(initial, w.instance, false),
            Err(GroupError::Stale)
        );
        assert_eq!(
            activation(initial, request().instance, true),
            Err(GroupError::Stale)
        );
        let mut later = w.instance;
        later.generation = 2;
        assert_eq!(activation(initial, later, true), Err(GroupError::Stale));
    }

    #[test]
    fn wrong_operation_or_missing_work_is_not_a_launch_permit() {
        let mut w = request();
        let b = w.binding.unwrap();
        assert_eq!(
            attributed(w, w.instance, b, Operation::Inspect),
            Err(GroupError::Stale)
        );
        w.sequence = 0;
        assert_eq!(
            attributed(w, w.instance, b, Operation::Guard),
            Err(GroupError::Stale)
        );
    }
}
