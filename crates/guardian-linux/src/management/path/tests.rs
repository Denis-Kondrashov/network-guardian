use super::*;
use crate::management::tests::fixture;
use guardian::scenario::IDE;

fn confirm_policy(reports: &GuardReports, r: &Report) {
    let work = r.work;
    let mut inv = reports.inventory().unwrap();
    inv.register(r.id, ResourceKind::GuardPolicy, work.into())
        .unwrap();
    inv.begin(r.id, work, 0).unwrap();
    let obs = Observation {
        work,
        id: r.id,
        kind: ResourceKind::GuardPolicy,
        owner: Some(work.into()),
        source: Source::Readback,
        complete: true,
        presence: Presence::Present,
        guard: r.status,
    };
    assert_eq!(inv.apply(&obs, 0).outcome, Outcome::Matches);
}

pub(super) fn setup() -> (Entry, GuardReports, PathToken) {
    let (_, entry) = fixture();
    let r = verified(&entry).unwrap();
    let reports = GuardReports::default();
    let work = r.work;
    confirm_policy(&reports, r);
    let flow = begin_flow(&reports, r, None, 0).unwrap();
    let engine = EngineOwner {
        instance: fixture().1.snapshot.instance,
        resource: ResourceId(8),
        pid: 42,
    };
    let token = PathToken {
        launch: entry.key,
        app: entry.application.id,
        engine,
        revision: entry.revision,
        policy: r.id,
        flow,
        work,
    };
    (entry, reports, token)
}

#[test]
fn policy_requires_verified_group_and_private_loopback() {
    for change in 0..8 {
        let (_, mut entry) = fixture();
        let r = entry.report.as_mut().unwrap();
        match change {
            0 => r.observed.resumed = true,
            1 => r.observed.policy = None,
            2 => r.debt = true,
            3 => r.observed.loopback_only = Some(false),
            4 => r.observed.verified_owner = false,
            5 => entry.snapshot.cleanup_requested = true,
            6 => entry.snapshot.members = None,
            _ => r.status.as_mut().unwrap().evidence.state = GuardState::Partial,
        }
        assert_eq!(verified(&entry).unwrap_err(), PathError::Owner);
    }
}

#[test]
fn token_binds_both_sessions_application_resources_and_revisions() {
    let (entry, _, token) = setup();
    let mut r = entry.report.clone().unwrap();
    assert!(!token.matches(&entry, token.engine, entry.revision, &r));
    r.work.sequence += 1;
    assert!(token.matches(&entry, token.engine, entry.revision, &r));
    for change in 0..10 {
        let mut t = token;
        match change {
            0 => t.engine.instance = fixture().1.snapshot.instance,
            1 => t.work.instance = fixture().1.snapshot.instance,
            2 => t.engine.instance.generation += 1,
            3 => t.app = ApplicationId(10),
            4 => t.policy = ResourceId(9),
            5 => t.work.binding.as_mut().unwrap().generation += 1,
            6 => t.revision += 1,
            7 => t.work.revision += 1,
            8 => t.engine.resource = ResourceId(19),
            _ => t.engine.pid += 1,
        }
        assert!(!t.matches(&entry, token.engine, entry.revision, &r));
    }
}

#[test]
fn preparation_and_probes_never_grant_or_deliver() {
    let (mut e, _, t) = setup();
    let p = &mut e.path;
    p.current = Some(t);
    p.committed(t, Action::Prepare, 4000);
    assert_eq!(
        p.accepts(Some(t), Action::Deliver(IDE)),
        Err(PathError::WrongPhase)
    );
    p.committed(t, Action::Observe, 4000);
    assert_eq!(p.snapshot.phase, PathPhase::Prepared);
    assert_eq!(p.snapshot.delivery, None);
    p.committed(t, Action::Permit, 4000);
    assert_eq!(p.snapshot.delivery, None);
    assert_eq!(
        p.accepts(Some(t), Action::Permit),
        Err(PathError::WrongPhase)
    );
    let mut old = t;
    old.work.sequence -= 1;
    assert_eq!(
        p.accepts(Some(old), Action::Deliver(IDE)),
        Err(PathError::Stale)
    );
    assert!(p.accepts(Some(t), Action::Deliver(IDE)).is_ok());
}

#[test]
fn cancellation_timeout_and_loss_leave_distinct_debt_without_reuse() {
    for (cause, phase) in [
        (None, PathPhase::Revoked),
        (Some(PathError::Unavailable), PathPhase::Unavailable),
        (Some(PathError::Timeout), PathPhase::Recheck),
        (Some(PathError::Cancelled), PathPhase::Recheck),
    ] {
        let (mut e, reports, t) = setup();
        let p = &mut e.path;
        p.current = Some(t);
        p.committed(t, Action::Deliver(IDE), 5000);
        p.close(&reports, cause);
        assert_eq!(p.snapshot.phase, phase);
        assert_eq!(p.snapshot.delivery, None);
        assert_eq!(p.snapshot.outstanding, 1);
        assert_eq!(p.accepts(Some(t), Action::Observe), Err(PathError::Stale));
        let mut inv = reports.inventory().unwrap();
        let record = inv.get(t.flow).unwrap();
        assert!(record.debt && !record.cleanup_confirmed());
        assert!(!inv.get(t.policy).unwrap().debt);
        assert!(inv.retire(t.flow, t.work.into()).is_err());
        assert_ne!(inv.next_id().unwrap(), t.flow);
    }
}

#[test]
fn late_close_cannot_affect_another_flow_or_session() {
    let (_, reports, t) = setup();
    let (_, other, u) = setup();
    let before = other.inventory().unwrap().snapshot();
    assert_eq!(
        other.inventory().unwrap().abandon_flow(t.flow, t.work),
        Err(RegistryError::Stale)
    );
    reports
        .inventory()
        .unwrap()
        .abandon_flow(t.flow, t.work)
        .unwrap();
    assert_eq!(other.inventory().unwrap().snapshot(), before);
    assert_eq!(u.flow, t.flow);
    assert_ne!(t, u);
}

#[test]
fn expired_read_cannot_consume_a_new_flow_or_replace_its_owner() {
    let (e, reports, t) = setup();
    let before = reports.inventory().unwrap().snapshot();
    assert_eq!(
        begin_flow(
            &reports,
            verified(&e).unwrap(),
            None,
            t.work.deadline as u64
        ),
        Err(PathError::Timeout)
    );
    assert_eq!(reports.inventory().unwrap().snapshot(), before);
}

#[test]
fn changed_profile_requires_observation_then_separate_permission() {
    let (mut e, _, t) = setup();
    let path = &mut e.path;
    path.current = Some(t);
    path.snapshot.phase = PathPhase::Recheck;
    assert_eq!(
        path.accepts(Some(t), Action::Permit),
        Err(PathError::WrongPhase)
    );
    assert!(path.accepts(Some(t), Action::Observe).is_ok());
    path.committed(t, Action::Observe, 5000);
    assert_eq!(path.snapshot.phase, PathPhase::Prepared);
    assert_eq!(
        path.accepts(Some(t), Action::Deliver(IDE)),
        Err(PathError::WrongPhase)
    );
    assert!(path.accepts(Some(t), Action::Permit).is_ok());
}

#[test]
fn exhausted_flow_budget_preserves_the_policy_and_all_abandoned_channels() {
    use crate::guard_backend::DEFAULT_LIMIT;
    let (entry, reports, mut token) = setup();
    let mut r = verified(&entry).unwrap().clone();
    let mut path = entry.path;
    for count in 1..=DEFAULT_LIMIT {
        path.current = Some(token);
        path.close(&reports, None);
        assert_eq!(path.snapshot.outstanding, count);
        r.work.sequence += 1;
        r.status.as_mut().unwrap().work = Some(r.work);
        confirm_policy(&reports, &r);
        let next = begin_flow(&reports, &r, None, 0);
        if count < DEFAULT_LIMIT {
            let flow = next.unwrap();
            assert!(flow.get() > token.flow.get());
            token.flow = flow;
            token.work = r.work;
        } else {
            assert_eq!(next, Err(PathError::Registry(RegistryError::Exhausted)));
        }
    }
    let inv = reports.inventory().unwrap();
    assert_eq!(
        inv.for_group(Group::Tree(token.launch.root)).count(),
        DEFAULT_LIMIT + 1
    );
    assert!(inv.get(r.id).unwrap().policy_confirmed());
    assert!(!inv.get(r.id).unwrap().debt);
    assert_eq!(
        inv.for_route(r.work.instance.route)
            .filter(|r| r.kind == ResourceKind::Flow && r.debt)
            .count(),
        DEFAULT_LIMIT
    );
}
