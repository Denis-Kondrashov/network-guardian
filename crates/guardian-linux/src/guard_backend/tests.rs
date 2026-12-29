use super::*;
use guardian::{
    runtime::{Clock, Coordinator, Service},
    scenario::*,
};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

const FIRST: Binding = Binding {
    group: Group::Tree(CHROME),
    generation: 4,
};
const SECOND: Binding = Binding {
    group: Group::Tree(IDE),
    generation: 3,
};

fn core() -> Coordinator {
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    c
}

struct Readings(Vec<(Readback, Option<Failure>)>);
impl Driver for Readings {
    fn perform(&mut self, _: Work, _: &Context<'_>, out: &mut Readback) -> Result<()> {
        let (reading, error) = self.0.remove(0);
        *out = reading;
        error.map_or(Ok(()), Err)
    }
}
fn reading() -> Readback {
    Readback {
        identity: Some((5, 40)),
        named: Some(true),
        policy: Some(true),
        loopback_only: Some(true),
        verified_owner: true,
        tcp_drops: Some(0),
        udp_drops: Some(0),
        ..Default::default()
    }
}
fn service(data: Vec<(Readback, Option<Failure>)>) -> (Service, GuardReports) {
    let adapter = LinuxGuard::with_driver(A, Box::new(Readings(data)));
    let reports = adapter.reports();
    let mut slot = Some(adapter);
    let service = Service::start(core(), Clock::Live(Instant::now()), |id| {
        if id == A {
            Box::new(slot.take().unwrap())
        } else {
            Box::<Inventory>::default()
        }
    })
    .unwrap();
    (service, reports)
}

fn send(s: &Service, r: &GuardReports, b: Binding, op: Operation) -> Report {
    s.request_guard(A, b, op).unwrap();
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        let current = s.guard(A, b.group).unwrap();
        if let Some(report) = r
            .latest(b.group)
            .filter(|p| p.status == current && p.work.operation == op)
        {
            return report;
        }
        assert!(Instant::now() < end, "{current:?}");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn duplicate_guard_and_inspection_share_identity_without_repeating_install() {
    let (s, r) = service(vec![(reading(), None), (reading(), None)]);
    let first = send(&s, &r, FIRST, Operation::Guard);
    assert_eq!(first.outcome, Outcome::Matches);
    assert_eq!(first.status.unwrap().evidence.effects, Default::default());
    assert!(!first.debt);
    assert_eq!(send(&s, &r, FIRST, Operation::Guard).work, first.work);
    let next = send(&s, &r, FIRST, Operation::Inspect);
    assert_ne!(next.work, first.work);
    assert_eq!(next.id, first.id);
    assert_eq!(next.outcome, Outcome::Matches);
}

#[test]
fn partial_effect_and_recheck_cannot_clear_debt_with_policy_only() {
    let partial = Readback {
        policy: None,
        ..reading()
    };
    let (s, r) = service(vec![
        (partial, Some(Failure::Command("nft", Some(1)))),
        (reading(), None),
    ]);
    let first = send(&s, &r, FIRST, Operation::Guard);
    assert_eq!(first.outcome, Outcome::Incomplete);
    assert_eq!(first.status.unwrap().evidence.state, GuardState::Partial);
    assert!(first.debt);
    let next = send(&s, &r, FIRST, Operation::Inspect);
    assert_eq!(next.observed.policy, Some(true));
    assert!(next.debt && next.status.unwrap().debt);
    assert_eq!(
        s.request_guard(A, FIRST, Operation::Guard),
        Err(Error::WrongState)
    );
}

#[test]
fn owner_conflict_on_one_group_does_not_poison_another() {
    let (s, r) = service(vec![
        (Readback::default(), Some(Failure::Conflict)),
        (reading(), None),
    ]);
    let first = send(&s, &r, FIRST, Operation::Guard);
    let second = send(&s, &r, SECOND, Operation::Guard);
    assert_eq!(first.outcome, Outcome::UnknownOwner);
    assert_eq!(first.status.unwrap().evidence.state, GuardState::Unknown);
    assert_ne!(first.id, second.id);
    assert_eq!(second.outcome, Outcome::Matches);
    assert!(s.state(A).unwrap().debt && !second.debt);
}

#[test]
fn surviving_and_detached_names_are_not_proof_of_full_revocation() {
    let detached = Readback {
        named: Some(false),
        policy: None,
        ..reading()
    };
    let (s, r) = service(vec![
        (reading(), None),
        (reading(), Some(Failure::Busy)),
        (detached, None),
    ]);
    let original = send(&s, &r, FIRST, Operation::Guard);
    let failure = send(&s, &r, FIRST, Operation::Revoke);
    assert_eq!(failure.observed.named, Some(true));
    assert_eq!(
        failure.status.unwrap().evidence.state,
        GuardState::CleanupIncomplete
    );
    assert!(failure.debt);
    let next = send(&s, &r, FIRST, Operation::Revoke);
    assert_eq!(next.id, original.id);
    assert_eq!(next.observed.named, Some(false));
    assert_eq!(next.outcome, Outcome::Incomplete);
    assert!(next.debt);
}

#[test]
fn old_generation_and_expired_work_cannot_replace_the_owner() {
    let mut c = core();
    c.request_guard(A, FIRST, Operation::Guard).unwrap();
    let w = c.state(A).unwrap().work.unwrap();
    let mut adapter = LinuxGuard::with_driver(A, Box::new(Readings(vec![])));
    assert_eq!(adapter.reserve(w, 5), Err(Failure::Timeout));
    let id = adapter.reserve(w, 0).unwrap();
    let mut old = w;
    old.binding.as_mut().unwrap().generation -= 1;
    assert_eq!(
        adapter.reserve(old, 0),
        Err(Failure::Registry(RegistryError::OwnerConflict))
    );
    let mut new_session = core();
    new_session
        .request_guard(A, FIRST, Operation::Guard)
        .unwrap();
    let other = new_session.state(A).unwrap().work.unwrap();
    assert_eq!(
        adapter.reserve(other, 0),
        Err(Failure::Registry(RegistryError::OwnerConflict))
    );
    assert_eq!(
        adapter.reports.inventory().unwrap().get(id).unwrap().work,
        Some(w)
    );
}

#[test]
fn late_result_is_lost_then_reconciled_with_new_work() {
    struct Late(Arc<AtomicU64>);
    impl Driver for Late {
        fn perform(&mut self, w: Work, _: &Context<'_>, obs: &mut Readback) -> Result<()> {
            *obs = reading();
            if w.operation == Operation::Guard {
                self.0.store(6, Ordering::Release);
            }
            Ok(())
        }
    }
    let clock = Arc::new(AtomicU64::new(0));
    let adapter = LinuxGuard::with_driver(A, Box::new(Late(clock.clone())));
    let r = adapter.reports();
    let mut slot = Some(adapter);
    let s = Service::start(core(), Clock::Manual(clock), |id| {
        if id == A {
            Box::new(slot.take().unwrap())
        } else {
            Box::<Inventory>::default()
        }
    })
    .unwrap();
    s.request_guard(A, FIRST, Operation::Guard).unwrap();
    let end = Instant::now() + Duration::from_secs(2);
    while r.latest(FIRST.group).is_none() {
        assert!(Instant::now() < end);
        thread::yield_now();
    }
    let lost = r.latest(FIRST.group).unwrap();
    assert!(lost.debt && lost.status.is_none());
    assert_eq!(
        s.guard(A, FIRST.group).unwrap().unwrap().error,
        Some(Error::Timeout)
    );
    let fresh = send(&s, &r, FIRST, Operation::Inspect);
    assert_eq!(fresh.id, lost.id);
    assert!(fresh.debt);
    assert_ne!(fresh.work, lost.work);
}

#[test]
fn per_route_budget_keeps_existing_debt_and_rejects_extra_reservations() {
    let mut c = core();
    let mut adapter = LinuxGuard::with_driver(A, Box::new(Readings(vec![]))).with_group_limit(1);
    c.request_guard(A, FIRST, Operation::Guard).unwrap();
    let w = c.state(A).unwrap().work.unwrap();
    let id = adapter.reserve(w, 0).unwrap();
    adapter
        .reports
        .inventory()
        .unwrap()
        .mark_lost(id, w)
        .unwrap();
    let _ = c.complete(w, Err(Error::Timeout));
    c.request_guard(A, SECOND, Operation::Guard).unwrap();
    assert_eq!(
        adapter.reserve(c.state(A).unwrap().work.unwrap(), 0),
        Err(Failure::Registry(RegistryError::Exhausted))
    );
    assert!(adapter.reports.inventory().unwrap().get(id).unwrap().debt);
}

#[test]
fn command_success_without_network_observation_is_partial() {
    let (s, r) = service(vec![(
        Readback {
            loopback_only: None,
            ..reading()
        },
        None,
    )]);
    let report = send(&s, &r, FIRST, Operation::Guard);
    assert_eq!(report.status.unwrap().evidence.state, GuardState::Partial);
    assert!(report.debt);
}

#[test]
fn a_missing_policy_is_not_a_negative_packet_observation() {
    let (s, r) = service(vec![(
        Readback {
            policy: Some(false),
            ..reading()
        },
        Some(Failure::InvalidReadback),
    )]);
    let report = send(&s, &r, FIRST, Operation::Guard);
    assert!(report.debt);
    assert_eq!(report.status.unwrap().evidence.effects, Default::default());
}

#[test]
fn tree_reservations_share_a_finite_session_budget_across_handles() {
    let adapter = LinuxGuard::with_driver(A, Box::new(Readings(vec![]))).with_group_limit(2);
    let first = adapter.reports();
    let second = first.clone();
    assert!(!first.admit_tree(B));
    assert!(first.admit_tree(A));
    assert!(second.admit_tree(A));
    assert!(!first.admit_tree(A));
    assert!(!GuardReports::default().admit_tree(A));
}

#[test]
fn completed_inspection_is_scoped_to_the_current_work_and_deadline() {
    let clock = Arc::new(AtomicU64::new(0));
    let adapter = LinuxGuard::with_driver(A, Box::new(Readings(vec![(reading(), None); 4])));
    let reports = adapter.reports();
    let mut slot = Some(adapter);
    let mut s = Service::start(core(), Clock::Manual(clock.clone()), |id| {
        if id == A {
            Box::new(slot.take().unwrap())
        } else {
            Box::<Inventory>::default()
        }
    })
    .unwrap();
    let guard = send(&s, &reports, FIRST, Operation::Guard);
    assert_eq!(s.inspection_time(guard.work), Err(Error::StaleEvent));
    let w = send(&s, &reports, FIRST, Operation::Inspect).work;
    assert_eq!(s.inspection_time(w), Ok(0));
    let mut changed = w;
    changed.deadline += 1;
    assert_eq!(s.inspection_time(changed), Err(Error::StaleEvent));
    changed = w;
    changed.revision += 1;
    assert_eq!(s.inspection_time(changed), Err(Error::StaleEvent));
    let next = send(&s, &reports, FIRST, Operation::Inspect).work;
    assert_eq!(s.inspection_time(w), Err(Error::StaleEvent));
    clock.store(next.deadline as u64, Ordering::Release);
    assert_eq!(s.inspection_time(next), Err(Error::Timeout));
    s.shutdown(Duration::from_secs(2)).unwrap();
    assert_eq!(s.inspection_time(next), Err(Error::Executor));
}

#[test]
fn revoke_invalidates_completed_inspection_without_waiting_for_new_admission() {
    let (s, reports) = service(vec![(reading(), None); 3]);
    send(&s, &reports, FIRST, Operation::Guard);
    let inspection = send(&s, &reports, FIRST, Operation::Inspect);
    assert!(s.inspection_time(inspection.work).is_ok());
    s.request_guard(A, FIRST, Operation::Revoke).unwrap();
    assert_eq!(s.inspection_time(inspection.work), Err(Error::StaleEvent));
}

#[test]
fn exhausted_route_still_accepts_cleanup_and_preserves_every_debt() {
    use guardian::domain::{App, Origin};
    let mut c = core();
    let mut a = LinuxGuard::with_driver(A, Box::new(Readings(vec![])));
    let b = LinuxGuard::with_driver(B, Box::new(Readings(vec![])));
    let reports = a.reports();
    assert_eq!(DEFAULT_LIMIT, 256);
    for i in 0..DEFAULT_LIMIT {
        let root = pid(1000 + i as u32);
        c.register(root, App::Chrome, Origin::Controlled).unwrap();
        let binding = Binding {
            group: Group::Tree(root),
            generation: 1,
        };
        assert!(reports.admit_tree(A));
        c.request_guard(A, binding, Operation::Guard).unwrap();
        let work = c.state(A).unwrap().work.unwrap();
        let id = a.reserve(work, 0).unwrap();
        reports.inventory().unwrap().mark_lost(id, work).unwrap();
        assert_eq!(c.complete(work, Err(Error::Timeout)), Err(Error::Timeout));
    }
    assert!(!reports.admit_tree(A));
    assert!(b.reports().admit_tree(B));
    c.request_guard(A, FIRST, Operation::Guard).unwrap();
    let extra = c.state(A).unwrap().work.unwrap();
    assert_eq!(
        a.reserve(extra, 0),
        Err(Failure::Registry(RegistryError::Exhausted))
    );
    assert_eq!(
        c.complete(extra, Err(Error::Exhausted)),
        Err(Error::Exhausted)
    );
    let first = Binding {
        group: Group::Tree(pid(1000)),
        generation: 1,
    };
    c.request_guard(A, first, Operation::Revoke).unwrap();
    let cleanup = c.state(A).unwrap().work.unwrap();
    let id = a.reserve(cleanup, 0).unwrap();
    assert_eq!(id.get(), 1);
    let inv = reports.inventory().unwrap();
    assert_eq!(inv.for_route(A).count(), DEFAULT_LIMIT);
    assert!(inv.for_route(A).all(|r| r.debt && !r.cleanup_confirmed()));
}
