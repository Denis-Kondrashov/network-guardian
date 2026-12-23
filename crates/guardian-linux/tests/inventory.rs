use guardian::{
    adapters::{Inventory, Kind, Work},
    domain::*,
    guard::*,
    runtime::*,
    scenario::*,
};
use guardian_linux::*;

const WEB: Binding = Binding {
    group: Group::Tree(CHROME),
    generation: 2,
};
const IDE_GROUP: Binding = Binding {
    group: Group::Tree(IDE),
    generation: 4,
};
const FOX: Binding = Binding {
    group: Group::Tree(FIREFOX),
    generation: 1,
};

fn controller() -> Coordinator {
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    c
}

fn request(c: &mut Coordinator, route: RouteId, binding: Binding, op: Operation) -> Work {
    c.request_guard(route, binding, op).unwrap();
    c.state(route).unwrap().work.unwrap()
}

fn add(inv: &mut ResourceInventory, w: Work) -> ResourceId {
    let id = inv.next_id().unwrap();
    inv.register(id, ResourceKind::Flow, ResourceOwner::from(w))
        .unwrap();
    id
}

fn observe(id: ResourceId, w: Work, guard: Option<GuardStatus>) -> Observation {
    Observation {
        id,
        work: w,
        kind: ResourceKind::Flow,
        owner: Some(ResourceOwner::from(w)),
        presence: Presence::Present,
        source: Source::Readback,
        complete: true,
        guard,
    }
}

fn finish(c: &mut Coordinator, w: Work, effects: RevocationResult) -> GuardStatus {
    let binding = w.binding.unwrap();
    let proof = GuardEvidence {
        binding,
        state: GuardState::Confirmed,
        effects,
    };
    c.complete(w, Inventory::guard_report(w, proof)).unwrap();
    c.guard(w.instance.route, binding.group).unwrap().unwrap()
}

fn full() -> RevocationResult {
    RevocationResult {
        new_connections_blocked: Some(true),
        old_path_blocked: Some(true),
        transport_closed: Some(true),
        resource_destroyed: Some(true),
    }
}

#[test]
fn registration_is_idempotent_and_rejects_conflicting_identity() {
    let mut c = controller();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let mut inv = ResourceInventory::default();
    let id = add(&mut inv, w);
    let owner = ResourceOwner::from(w);
    assert_eq!(inv.register(id, ResourceKind::Flow, owner), Ok(()));
    assert_eq!(
        inv.register(id, ResourceKind::GroupDns, owner),
        Err(RegistryError::IdentityConflict)
    );
    let other = ResourceOwner::group(w.instance, IDE_GROUP);
    assert_eq!(
        inv.register(id, ResourceKind::Flow, other),
        Err(RegistryError::OwnerConflict)
    );
    assert_eq!(inv.for_route(A).count(), 1);
    assert_eq!(inv.for_group(WEB.group).count(), 1);
    assert_eq!(inv.for_group(IDE_GROUP.group).count(), 0);
    assert_eq!(inv.ownership(id, owner), Ownership::Unknown);
    assert_eq!(inv.get(id).unwrap().lifecycle, Lifecycle::Registered);
    assert_eq!(inv.get(id).unwrap().confirmed, None);
}

#[test]
fn confirmation_and_snapshot_are_attributed_to_one_operation() {
    let mut c = controller();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let mut inv = ResourceInventory::default();
    let id = add(&mut inv, w);
    inv.begin(id, w, 0).unwrap();
    assert_eq!(
        inv.ownership(id, ResourceOwner::from(w)),
        Ownership::Unfinished
    );
    let snapshot = inv.snapshot();
    let status = finish(&mut c, w, RevocationResult::default());
    let obs = observe(id, w, Some(status));
    assert_eq!(inv.reconcile(&obs, 0).outcome, Outcome::Matches);
    assert_eq!(inv.snapshot(), snapshot);
    assert_eq!(inv.apply(&obs, 0).outcome, Outcome::Matches);
    assert_eq!(snapshot.get(id).unwrap().lifecycle, Lifecycle::Pending);
    let r = inv.get(id).unwrap();
    assert_eq!(r.confirmed.unwrap().work, w);
    assert_eq!(r.confirmed.unwrap().presence, Presence::Present);
    assert!(r.policy_confirmed());
    assert!(!r.cleanup_confirmed());
    assert_eq!(inv.ownership(id, r.owner), Ownership::Owned);
    let after = inv.snapshot();
    assert_eq!(inv.apply(&obs, 0).outcome, Outcome::Stale);
    assert_eq!(after, inv.snapshot());
}

#[test]
fn route_stop_checks_exact_creation_instance_and_every_group_reference() {
    let mut c = controller();
    let mut transport = Inventory::default();
    let mut inv = ResourceInventory::default();
    issue(&mut c, Action::Connect(A)).unwrap();
    let start = loop {
        let w = c.state(A).unwrap().work.unwrap();
        c.complete(w, transport.apply(w, 0)).unwrap();
        if w.operation == Operation::Start {
            break w;
        }
    };
    let kind = ResourceKind::Route(Kind::Engine);
    let owner = ResourceOwner::route(start.instance);
    let web = ResourceOwner::group(start.instance, WEB);
    let editor = ResourceOwner::group(start.instance, IDE_GROUP);
    let id = inv.next_id().unwrap();
    inv.register(id, kind, owner).unwrap();
    assert_eq!(inv.attach(id, web), Err(RegistryError::Unconfirmed));
    inv.begin(id, start, 0).unwrap();
    let proof = Observation {
        kind,
        ..observe(id, start, None)
    };
    assert_eq!(inv.apply(&proof, 0).outcome, Outcome::Matches);
    inv.attach(id, web).unwrap();
    inv.attach(id, web).unwrap();
    inv.attach(id, editor).unwrap();
    assert_eq!(inv.ownership(id, owner), Ownership::Shared);
    assert_eq!(inv.get(id).unwrap().users().count(), 2);
    assert_eq!(inv.for_route(A).count(), 1);
    assert_eq!(inv.for_group(WEB.group).count(), 1);
    issue(&mut c, Action::Stop(A)).unwrap();
    let inspect = c.state(A).unwrap().work.unwrap();
    c.complete(inspect, transport.apply(inspect, 0)).unwrap();
    let stop = c.state(A).unwrap().work.unwrap();
    assert_eq!(stop.operation, Operation::Stop);
    assert_ne!(stop.instance, start.instance);
    assert_eq!(stop.target.unwrap().instance, start.instance);
    assert_eq!(
        inv.ownership(id, ResourceOwner::from(stop)),
        Ownership::PreviousGeneration
    );
    assert_eq!(inv.begin(id, stop, 0), Err(RegistryError::InUse));
    let wrong = ResourceOwner::group(
        start.instance,
        Binding {
            generation: 7,
            ..WEB
        },
    );
    assert_eq!(inv.detach(id, wrong), Err(RegistryError::OwnerConflict));
    inv.detach(id, web).unwrap();
    assert_eq!(inv.for_group(WEB.group).count(), 0);
    assert_eq!(inv.for_group(IDE_GROUP.group).next().unwrap().id, id);
    assert_eq!(inv.begin(id, stop, 0), Err(RegistryError::InUse));
    assert_eq!(inv.retire(id, owner), Err(RegistryError::InUse));
    inv.detach(id, editor).unwrap();
    let mut bad = stop;
    bad.target.as_mut().unwrap().instance = stop.instance;
    assert_eq!(inv.begin(id, bad, 0), Err(RegistryError::IdentityConflict));
    inv.begin(id, stop, 0).unwrap();
    assert_eq!(inv.attach(id, web), Err(RegistryError::Unconfirmed));
    c.complete(stop, transport.apply(stop, 0)).unwrap();
    let gone = Observation {
        work: stop,
        presence: Presence::Absent,
        ..proof
    };
    assert_eq!(inv.apply(&gone, 0).changed, Some(true));
    inv.retire(id, owner).unwrap();
    assert_eq!(inv.for_route(A).count(), 0);
    assert_eq!(inv.register(id, kind, owner), Err(RegistryError::Stale));
}

#[test]
fn group_cleanup_requires_absence_and_four_effects_in_the_same_inspection() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let first = request(&mut c, A, WEB, Operation::Revoke);
    let id = add(&mut inv, first);
    let owner = ResourceOwner::from(first);
    let halves = [
        RevocationResult {
            new_connections_blocked: Some(true),
            old_path_blocked: Some(true),
            ..Default::default()
        },
        RevocationResult {
            transport_closed: Some(true),
            resource_destroyed: Some(true),
            ..Default::default()
        },
    ];
    for (index, effects) in halves.into_iter().enumerate() {
        let w = if index == 0 {
            first
        } else {
            request(&mut c, A, WEB, Operation::Inspect)
        };
        inv.begin(id, w, 0).unwrap();
        let status = finish(&mut c, w, effects);
        let obs = Observation {
            presence: Presence::Absent,
            ..observe(id, w, Some(status))
        };
        assert_eq!(inv.apply(&obs, 0).outcome, Outcome::Incomplete);
        let r = inv.get(id).unwrap();
        assert_eq!(r.guard.unwrap().effects, effects);
        assert!(r.debt && !r.cleanup_confirmed());
        assert_eq!(inv.retire(id, owner), Err(RegistryError::Unconfirmed));
    }
    let w = request(&mut c, A, WEB, Operation::Inspect);
    inv.begin(id, w, 0).unwrap();
    let proof = finish(&mut c, w, full());
    assert_eq!(
        inv.apply(&observe(id, w, Some(proof)), 0).outcome,
        Outcome::CleanupRequired
    );
    assert!(inv.get(id).unwrap().policy_confirmed());
    assert!(!inv.get(id).unwrap().cleanup_confirmed());
    let w = request(&mut c, A, WEB, Operation::Inspect);
    inv.begin(id, w, 0).unwrap();
    let proof = finish(&mut c, w, full());
    let gone = Observation {
        presence: Presence::Absent,
        ..observe(id, w, Some(proof))
    };
    assert_eq!(inv.apply(&gone, 0).outcome, Outcome::Matches);
    assert!(inv.get(id).unwrap().cleanup_confirmed());
    inv.retire(id, owner).unwrap();
    assert_eq!(inv.apply(&gone, 0).outcome, Outcome::UnknownResource);
}

#[test]
fn lost_reply_never_reuses_the_old_confirmation() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let id = add(&mut inv, w);
    inv.begin(id, w, 0).unwrap();
    let proof = finish(&mut c, w, RevocationResult::default());
    inv.apply(&observe(id, w, Some(proof)), 0);
    let previous = inv.get(id).unwrap().confirmed;
    let revoke = request(&mut c, A, WEB, Operation::Revoke);
    inv.begin(id, revoke, 0).unwrap();
    inv.begin(id, revoke, 0).unwrap();
    c.complete(revoke, Err(Error::Executor)).unwrap_err();
    let check = request(&mut c, A, WEB, Operation::Inspect);
    assert_eq!(inv.begin(id, check, 0), Err(RegistryError::Unfinished));
    assert_eq!(
        inv.apply(&observe(id, check, None), 0).outcome,
        Outcome::FinishPrevious
    );
    assert_eq!(inv.mark_lost(id, w), Err(RegistryError::Stale));
    inv.mark_lost(id, revoke).unwrap();
    assert_eq!(inv.get(id).unwrap().lifecycle, Lifecycle::Unknown);
    assert_eq!(inv.get(id).unwrap().confirmed, previous);
    assert!(!inv.get(id).unwrap().policy_confirmed());
    assert_eq!(inv.begin(id, revoke, 0), Err(RegistryError::Stale));
    inv.begin(id, check, 0).unwrap();
    let before = inv.snapshot();
    assert_eq!(
        inv.apply(&observe(id, revoke, None), 0).outcome,
        Outcome::Stale
    );
    assert_eq!(inv.snapshot(), before);
    let status = finish(&mut c, check, full());
    let gone = Observation {
        presence: Presence::Absent,
        ..observe(id, check, Some(status))
    };
    assert_eq!(inv.apply(&gone, 0).changed, Some(true));
    assert!(inv.get(id).unwrap().cleanup_confirmed());
}

#[test]
fn owner_conflict_and_incomplete_observations_never_prove_absence() {
    let mut c = controller();
    let w = request(&mut c, A, WEB, Operation::Revoke);
    let proof = finish(&mut c, w, full());
    for (mode, expected) in [
        Outcome::Incomplete,
        Outcome::UnknownOwner,
        Outcome::OwnerConflict,
        Outcome::IdentityConflict,
        Outcome::Recheck,
        Outcome::Recheck,
        Outcome::Recheck,
        Outcome::Recheck,
    ]
    .into_iter()
    .enumerate()
    {
        let mut inv = ResourceInventory::default();
        let id = add(&mut inv, w);
        inv.begin(id, w, 0).unwrap();
        let mut obs = Observation {
            presence: Presence::Absent,
            ..observe(id, w, Some(proof))
        };
        match mode {
            0 => obs.complete = false,
            1 => obs.owner = None,
            2 => obs.owner = Some(ResourceOwner::group(w.instance, IDE_GROUP)),
            3 => obs.kind = ResourceKind::GroupDns,
            4 => obs.source = Source::CommandReply,
            5 => obs.source = Source::RecoveryRecord,
            6 => obs.presence = Presence::Unknown,
            _ => obs.guard = None,
        }
        assert_eq!(inv.apply(&obs, 0).outcome, expected);
        let r = inv.get(id).unwrap();
        assert!(r.debt && r.confirmed.is_none() && !r.cleanup_confirmed());
        assert_eq!(r.source, Some(obs.source));
        assert_eq!(inv.ownership(id, r.owner), Ownership::Unknown);
    }
}

#[test]
fn old_or_inconsistent_guard_status_cannot_confirm_the_current_operation() {
    let mut c = controller();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let status = finish(&mut c, w, RevocationResult::default());
    let mut inv = ResourceInventory::default();
    let id = add(&mut inv, w);
    inv.begin(id, w, 0).unwrap();
    let mut stale = status;
    stale.work.as_mut().unwrap().revision += 1;
    assert_eq!(
        inv.apply(&observe(id, w, Some(stale)), 0).outcome,
        Outcome::Stale
    );
    let mut failed = status;
    failed.error = Some(Error::Executor);
    assert_eq!(
        inv.apply(&observe(id, w, Some(failed)), 0).outcome,
        Outcome::Recheck
    );
    assert!(!inv.get(id).unwrap().policy_confirmed());
}

#[test]
fn transport_identity_cannot_be_registered_under_a_second_serial() {
    let mut c = controller();
    issue(&mut c, Action::Connect(A)).unwrap();
    let owner = ResourceOwner::route(c.state(A).unwrap().instance);
    let mut inv = ResourceInventory::default();
    let kind = ResourceKind::Route(Kind::Tun);
    inv.register(inv.next_id().unwrap(), kind, owner).unwrap();
    let next = inv.next_id().unwrap();
    assert_eq!(
        inv.register(next, kind, owner),
        Err(RegistryError::IdentityConflict)
    );
    assert_eq!(inv.next_id(), Ok(next));
}

#[test]
fn a_new_resource_does_not_reopen_a_previous_operation() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let first = request(&mut c, A, WEB, Operation::Guard);
    let proof = finish(&mut c, first, RevocationResult::default());
    let second = request(&mut c, A, WEB, Operation::Inspect);
    let id = add(&mut inv, second);
    inv.begin(id, second, 0).unwrap();
    let other = add(&mut inv, second);
    assert_eq!(inv.begin(other, first, 0), Err(RegistryError::Stale));
    assert_ne!(
        inv.apply(&observe(other, first, Some(proof)), 0).outcome,
        Outcome::Matches
    );
    inv.begin(other, second, 0).unwrap();
}

#[test]
fn group_generation_advances_only_after_verified_retirement() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let w = request(&mut c, A, WEB, Operation::Revoke);
    let old = ResourceOwner::from(w);
    let id = add(&mut inv, w);
    let next = Binding {
        generation: WEB.generation + 1,
        ..WEB
    };
    let new_owner = ResourceOwner::group(w.instance, next);
    assert_eq!(inv.ownership(id, new_owner), Ownership::PreviousGeneration);
    let new_id = inv.next_id().unwrap();
    assert_eq!(
        inv.register(new_id, ResourceKind::Flow, new_owner),
        Err(RegistryError::InUse)
    );
    inv.begin(id, w, 0).unwrap();
    let proof = finish(&mut c, w, full());
    let read = Observation {
        presence: Presence::Absent,
        ..observe(id, w, Some(proof))
    };
    inv.apply(&read, 0);
    assert_eq!(inv.retire(id, new_owner), Err(RegistryError::OwnerConflict));
    inv.retire(id, old).unwrap();
    let current = request(&mut c, A, next, Operation::Guard);
    assert_eq!(current.instance, w.instance);
    assert_eq!(add(&mut inv, current), new_id);
    assert_eq!(
        inv.register(inv.next_id().unwrap(), ResourceKind::Flow, old),
        Err(RegistryError::Stale)
    );
    inv.begin(new_id, current, 0).unwrap();
    assert_eq!(
        inv.apply(&Observation { id: new_id, ..read }, 0).outcome,
        Outcome::Stale
    );
    assert_eq!(inv.get(new_id).unwrap().lifecycle, Lifecycle::Pending);
}

#[test]
fn operation_revision_deadline_and_both_generations_are_fenced() {
    let mut c = controller();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let mut inv = ResourceInventory::default();
    let id = add(&mut inv, w);
    inv.begin(id, w, 0).unwrap();
    let proof = finish(&mut c, w, RevocationResult::default());
    let original = observe(id, w, Some(proof));
    let before = inv.snapshot();
    for field in 0..7 {
        let mut obs = original;
        match field {
            0 => obs.work.instance.generation += 1,
            1 => obs.work.binding.as_mut().unwrap().generation += 1,
            2 => obs.work.sequence -= 1,
            3 => obs.work.revision += 1,
            4 => obs.work.deadline += 1,
            5 => obs.work.instance.route = B,
            _ => obs.work.operation = Operation::Revoke,
        }
        assert_eq!(inv.apply(&obs, 0).outcome, Outcome::Stale);
        assert_eq!(inv.snapshot(), before);
    }
    assert_eq!(
        inv.apply(&original, OP_TIMEOUT_SECS).outcome,
        Outcome::Expired
    );
    assert!(inv.get(id).unwrap().debt);
    assert_eq!(
        inv.begin(id, w, OP_TIMEOUT_SECS),
        Err(RegistryError::Expired)
    );
    let newer = request(&mut c, A, WEB, Operation::Inspect);
    let invalid = Work {
        revision: 0,
        ..newer
    };
    assert_eq!(inv.begin(id, invalid, 0), Err(RegistryError::Stale));
}

#[test]
fn another_session_cannot_register_or_confirm_resources() {
    let mut c = controller();
    let mut other = controller();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let prior = request(&mut other, A, WEB, Operation::Guard);
    assert_eq!(w.sequence, prior.sequence);
    assert!(!w.instance.same_session(prior.instance));
    let mut inv = ResourceInventory::default();
    let id = add(&mut inv, w);
    let foreign = ResourceOwner::from(prior);
    assert_eq!(inv.ownership(id, foreign), Ownership::Foreign);
    assert_eq!(
        inv.register(inv.next_id().unwrap(), ResourceKind::Flow, foreign),
        Err(RegistryError::OwnerConflict)
    );
    assert_eq!(inv.begin(id, prior, 0), Err(RegistryError::OwnerConflict));
    inv.begin(id, w, 0).unwrap();
    let proof = finish(&mut other, prior, full());
    assert_eq!(
        inv.apply(&observe(id, w, Some(proof)), 0).outcome,
        Outcome::Stale
    );
    assert_eq!(inv.get(id).unwrap().lifecycle, Lifecycle::Pending);
}

#[test]
fn only_explicit_complete_readback_can_establish_a_missing_resource() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let id = add(&mut inv, w);
    inv.begin(id, w, 0).unwrap();
    let statement = finish(&mut c, w, RevocationResult::default());
    inv.apply(&observe(id, w, Some(statement)), 0);
    for presence in [Presence::Present, Presence::Absent] {
        let w = request(&mut c, A, WEB, Operation::Inspect);
        inv.begin(id, w, 0).unwrap();
        let proof = finish(&mut c, w, RevocationResult::default());
        let obs = Observation {
            presence,
            ..observe(id, w, Some(proof))
        };
        let plan = inv.reconcile(&obs, 0);
        assert_eq!(plan.changed, Some(presence == Presence::Absent));
        assert_eq!(inv.apply(&obs, 0), plan);
        assert_eq!(
            plan.outcome,
            if presence == Presence::Absent {
                Outcome::Missing
            } else {
                Outcome::Matches
            }
        );
    }
    let r = inv.get(id).unwrap();
    assert!(r.debt && !r.cleanup_confirmed());
    assert_eq!(r.confirmed.unwrap().presence, Presence::Absent);
    assert_eq!(inv.retire(id, r.owner), Err(RegistryError::Unconfirmed));
}

#[test]
fn partial_cleanup_and_violation_preserve_negative_observations() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let w = request(&mut c, A, WEB, Operation::Revoke);
    let id = add(&mut inv, w);
    let effects = RevocationResult {
        resource_destroyed: Some(false),
        ..full()
    };
    inv.begin(id, w, 0).unwrap();
    let status = finish(&mut c, w, effects);
    assert_eq!(status.evidence.state, GuardState::CleanupIncomplete);
    assert_eq!(
        inv.apply(&observe(id, w, Some(status)), 0).outcome,
        Outcome::CleanupRequired
    );
    let r = inv.get(id).unwrap();
    assert!(r.debt && !r.cleanup_confirmed());
    assert_eq!(r.guard.unwrap().effects, effects);
    let w = request(&mut c, A, WEB, Operation::Inspect);
    inv.begin(id, w, 0).unwrap();
    let effects = RevocationResult {
        old_path_blocked: Some(false),
        ..Default::default()
    };
    let status = finish(&mut c, w, effects);
    assert_eq!(status.evidence.state, GuardState::Violation);
    inv.apply(&observe(id, w, Some(status)), 0);
    assert_eq!(inv.get(id).unwrap().guard.unwrap().effects, effects);
}

#[test]
fn one_group_failure_and_retirement_preserve_siblings_and_other_routes() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let mut ids = Vec::new();
    for (route, binding) in [(A, WEB), (A, IDE_GROUP), (B, FOX)] {
        let w = request(&mut c, route, binding, Operation::Guard);
        let id = add(&mut inv, w);
        ids.push(id);
        inv.begin(id, w, 0).unwrap();
        let status = finish(&mut c, w, Default::default());
        inv.apply(&observe(id, w, Some(status)), 0);
    }
    let before = inv.snapshot();
    let w = request(&mut c, A, WEB, Operation::Revoke);
    inv.begin(ids[0], w, 0).unwrap();
    inv.mark_lost(ids[0], w).unwrap();
    c.complete(w, Err(Error::Executor)).unwrap_err();
    let w = request(&mut c, A, WEB, Operation::Inspect);
    inv.begin(ids[0], w, 0).unwrap();
    let proof = finish(&mut c, w, full());
    let read = Observation {
        presence: Presence::Absent,
        ..observe(ids[0], w, Some(proof))
    };
    inv.apply(&read, 0);
    inv.retire(ids[0], ResourceOwner::from(w)).unwrap();
    assert_eq!(inv.for_route(A).count(), 1);
    assert_eq!(inv.for_route(B).count(), 1);
    for id in &ids[1..] {
        assert_eq!(before.get(*id), inv.get(*id));
    }
}

#[test]
fn surviving_tree_and_new_launch_of_the_same_pid_keep_separate_inventory() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let w = request(&mut c, A, IDE_GROUP, Operation::Guard);
    let id = add(&mut inv, w);
    inv.begin(id, w, 0).unwrap();
    let status = finish(&mut c, w, Default::default());
    inv.apply(&observe(id, w, Some(status)), 0);
    c.exit(IDE).unwrap();
    c.exit(TERMINAL).unwrap();
    c.register(pid(70), App::Python, Origin::Child(IDE_GIT))
        .unwrap();
    c.exit(IDE_GIT).unwrap();
    let reused = ProcessId {
        launch: 71,
        generation: 2,
        ..IDE
    };
    c.register(reused, App::Ide, Origin::Controlled).unwrap();
    let new = Binding {
        group: Group::Tree(reused),
        ..IDE_GROUP
    };
    let w = request(&mut c, A, new, Operation::Guard);
    let second = add(&mut inv, w);
    finish(&mut c, w, Default::default());
    assert_eq!(inv.for_group(IDE_GROUP.group).next().unwrap().id, id);
    assert_eq!(inv.for_group(new.group).next().unwrap().id, second);
    assert_eq!(
        inv.ownership(id, ResourceOwner::from(w)),
        Ownership::Foreign
    );
    let old = request(&mut c, A, IDE_GROUP, Operation::Inspect);
    inv.begin(id, old, 0).unwrap();
    assert_eq!(inv.get(second).unwrap().lifecycle, Lifecycle::Registered);
    assert!(matches!(c.decide(process(pid(70))), Decision::Block(_)));
}

#[test]
fn invalid_scope_and_unsupported_properties_are_not_confirmations() {
    let mut c = controller();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let mut inv = ResourceInventory::default();
    let id = inv.next_id().unwrap();
    let owner = ResourceOwner::from(w);
    let route = ResourceOwner::route(w.instance);
    for (kind, bad) in [
        (ResourceKind::Flow, route),
        (ResourceKind::Route(Kind::Dns), owner),
        (
            ResourceKind::GuardPolicy,
            ResourceOwner::group(
                w.instance,
                Binding {
                    generation: 0,
                    ..WEB
                },
            ),
        ),
    ] {
        assert_eq!(
            inv.register(id, kind, bad),
            Err(RegistryError::InvalidScope)
        );
    }
    inv.register(id, ResourceKind::GroupDns, owner).unwrap();
    let grant = Work {
        operation: Operation::Grant,
        ..w
    };
    assert_eq!(inv.begin(id, grant, 0), Err(RegistryError::Unsupported));
    inv.begin(id, w, 0).unwrap();
    let pending = c.guard(A, WEB.group).unwrap().unwrap();
    let reading = Observation {
        kind: ResourceKind::GroupDns,
        ..observe(id, w, Some(pending))
    };
    assert_eq!(inv.apply(&reading, 0).outcome, Outcome::FinishPrevious);
    let mut proof = finish(&mut c, w, Default::default());
    proof.evidence.state = GuardState::Unknown;
    let reading = Observation {
        guard: Some(proof),
        ..reading
    };
    assert_eq!(inv.apply(&reading, 0).outcome, Outcome::Recheck);
    assert!(!inv.get(id).unwrap().policy_confirmed());
}

#[test]
fn stale_inner_report_cannot_consume_a_newer_request_even_when_incomplete() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let old = finish(&mut c, w, Default::default());
    let check = request(&mut c, A, WEB, Operation::Inspect);
    let id = add(&mut inv, check);
    inv.begin(id, check, 0).unwrap();
    let before = inv.snapshot();
    let stale = Observation {
        complete: false,
        owner: None,
        ..observe(id, check, Some(old))
    };
    assert_eq!(inv.apply(&stale, 0).outcome, Outcome::Stale);
    assert_eq!(inv.snapshot(), before);
}

#[test]
fn scale_indexes_cover_many_routes_groups_and_repeated_reads() {
    let mut p = profile();
    p.routes.clear();
    p.sites.clear();
    p.apps.clear();
    let route = |n| RouteId(char::from_u32(0x400 + n).unwrap());
    p.docker = route(0);
    for n in 0..64 {
        p.routes.push(RouteSpec {
            id: route(n),
            hops: vec![ServerId(1)],
        });
        for app in [2 * n, 2 * n + 1] {
            p.apps.push((App::Custom(app), route(n)));
        }
    }
    let mut c = Coordinator::deferred(p).unwrap();
    let mut inv = ResourceInventory::default();
    for n in 0..128 {
        let root = pid(1 + n);
        let binding = Binding {
            group: Group::Tree(root),
            generation: 1,
        };
        let route = route(n / 2);
        c.register(root, App::Custom(n), Origin::Controlled)
            .unwrap();
        let w = request(&mut c, route, binding, Operation::Guard);
        let proof = finish(&mut c, w, Default::default());
        for _ in 0..32 {
            let id = add(&mut inv, w);
            inv.begin(id, w, 0).unwrap();
            assert_eq!(
                inv.apply(&observe(id, w, Some(proof)), 0).outcome,
                Outcome::Matches
            );
        }
        assert_eq!(inv.for_group(binding.group).count(), 32);
        assert_eq!(
            inv.for_route(route).count(),
            if n % 2 == 0 { 32 } else { 64 }
        );
    }
    let before = inv.snapshot();
    let binding = Binding {
        group: Group::Tree(pid(1)),
        generation: 1,
    };
    let id = inv.for_group(binding.group).next().unwrap().id;
    for _ in 0..1000 {
        let w = request(&mut c, route(0), binding, Operation::Inspect);
        inv.begin(id, w, 0).unwrap();
        let proof = finish(&mut c, w, Default::default());
        assert_eq!(
            inv.apply(&observe(id, w, Some(proof)), 0).changed,
            Some(false)
        );
    }
    let after = inv.snapshot();
    assert_eq!(after.records().len(), 4096);
    assert_eq!(
        after
            .records()
            .filter(|r| before.get(r.id) != Some(*r))
            .count(),
        1
    );
}

#[test]
fn newer_work_for_the_same_binding_supersedes_delayed_reports_for_other_resources() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let w = request(&mut c, A, WEB, Operation::Guard);
    let first = add(&mut inv, w);
    let other = add(&mut inv, w);
    inv.begin(first, w, 0).unwrap();
    let proof = finish(&mut c, w, Default::default());
    let revoke = request(&mut c, A, WEB, Operation::Revoke);
    inv.begin(other, revoke, 0).unwrap();
    let delayed = observe(first, w, Some(proof));
    assert_eq!(inv.apply(&delayed, 0).outcome, Outcome::Stale);
    assert!(!inv.get(first).unwrap().policy_confirmed());
    inv.mark_lost(first, w).unwrap();
    inv.begin(first, revoke, 0).unwrap();
}

#[test]
fn invalid_root_fields_cannot_create_group_ownership() {
    let mut c = controller();
    let mut inv = ResourceInventory::default();
    let w = request(&mut c, A, WEB, Operation::Guard);
    for root in [
        ProcessId {
            launch: 0,
            ..CHROME
        },
        ProcessId { pid: 0, ..CHROME },
        ProcessId {
            generation: 0,
            ..CHROME
        },
    ] {
        let bad = ResourceOwner::group(
            w.instance,
            Binding {
                group: Group::Tree(root),
                ..WEB
            },
        );
        assert_eq!(
            inv.register(inv.next_id().unwrap(), ResourceKind::Flow, bad),
            Err(RegistryError::InvalidScope)
        );
    }
}
