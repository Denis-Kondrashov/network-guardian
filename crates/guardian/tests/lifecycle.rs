use guardian::{adapters::*, domain::*, runtime::*, scenario::*};

fn setup_pair() -> (Coordinator, Inventory) {
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    issue(&mut c, Action::Connect(B)).unwrap();
    let mut neighbor = Inventory::default();
    while let Some(w) = c.state(B).unwrap().work {
        c.complete(w, neighbor.apply(w, c.now())).unwrap();
    }
    confirm(&mut c, B).unwrap();
    issue(&mut c, Action::Connect(A)).unwrap();
    (c, Inventory::default())
}

fn next(c: &Coordinator) -> Work {
    c.state(A).unwrap().work.unwrap()
}
fn blocked(c: &Coordinator) {
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    assert_eq!(c.decide(process(FIREFOX)), Decision::Via(B, Path::Tree));
}
fn step(c: &mut Coordinator, inv: &mut Inventory) {
    blocked(c);
    let w = next(c);
    c.complete(w, inv.apply(w, c.now())).unwrap();
}
fn until(c: &mut Coordinator, inv: &mut Inventory, op: Operation) {
    for _ in 0..15 {
        if next(c).operation == op {
            return;
        }
        step(c, inv);
    }
    panic!("missing {op:?}");
}
fn drain(c: &mut Coordinator, inv: &mut Inventory) {
    for _ in 0..16 {
        if c.state(A).unwrap().work.is_none() {
            return;
        }
        step(c, inv);
    }
    panic!("unbounded plan");
}
fn finish(c: &mut Coordinator, inv: &mut Inventory) {
    drain(c, inv);
    blocked(c);
    assert!(inv.guarded);
    assert_eq!(inv.owned.len(), 3);
    assert_eq!(inv.flows, 0);
    confirm(c, A).unwrap();
    assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
    assert!(!c.state(A).unwrap().debt);
}
const START: [Operation; 6] = [
    Operation::Inspect,
    Operation::Guard,
    Operation::CreateTun,
    Operation::CreateDns,
    Operation::Start,
    Operation::Verify,
];

#[test]
fn each_effect_requires_evidence_and_lost_replies_are_reconciled() {
    for op in START {
        for mode in 0..3 {
            let (mut c, mut inv) = setup_pair();
            let neighbor = *c.state(B).unwrap();
            for expected in START {
                let w = next(&c);
                assert_eq!(w.operation, expected);
                assert_eq!(c.begin_probe(A), Err(Error::WrongState));
                if op == expected {
                    break;
                }
                step(&mut c, &mut inv);
            }
            let w = next(&c);
            if mode != 0 {
                inv.apply(w, c.now()).unwrap();
            }
            if mode == 2 {
                c.advance(OP_TIMEOUT_SECS).unwrap();
                assert_eq!(c.state(A).unwrap().error, Some(Error::Timeout));
            } else {
                assert_eq!(
                    c.complete(w, Err(Error::Adapter(op))),
                    Err(Error::Adapter(op))
                );
            }
            assert!(c.state(A).unwrap().debt);
            blocked(&c);
            retry_due(&mut c, A).unwrap();
            let replacement = next(&c);
            assert_eq!(c.complete(w, Ok(inv.clone())), Err(Error::StaleEvent));
            assert_eq!(next(&c), replacement);
            finish(&mut c, &mut inv);
            assert_eq!(*c.state(B).unwrap(), neighbor, "{op:?} mode={mode}");
        }
    }
}

#[test]
fn unavailable_capabilities_unknown_owners_and_bad_observations_block() {
    for op in START
        .into_iter()
        .chain([Operation::Stop, Operation::Release])
    {
        let (mut c, mut inv) = setup_pair();
        inv.missing = Some(op);
        loop {
            let w = next(&c);
            if let Err(e) = c.complete(w, inv.apply(w, 0)) {
                assert_eq!(e, Error::Unsupported);
                break;
            }
        }
        blocked(&c);
        inv.missing = None;
        retry_due(&mut c, A).unwrap();
        finish(&mut c, &mut inv);
    }
    let (mut c, mut inv) = setup_pair();
    inv.unknown = true;
    let w = next(&c);
    assert_eq!(c.complete(w, inv.apply(w, 0)), Err(Error::UnknownOwner));
    inv.unknown = false;
    retry_due(&mut c, A).unwrap();
    let w = next(&c);
    assert_eq!(
        c.complete(w, Ok(Inventory::default())),
        Err(Error::Observation)
    );
    blocked(&c);
    retry_due(&mut c, A).unwrap();
    finish(&mut c, &mut inv);
}

#[test]
fn deadlines_dominate_delivery_order_and_duplicate_or_foreign_completion() {
    for time in [4, 5, 6] {
        for tick_first in [false, true] {
            let (mut c, mut inv) = setup_pair();
            let (other, _) = setup_pair();
            let w = next(&c);
            assert_eq!(
                c.complete(next(&other), Err(Error::Executor)),
                Err(Error::StaleEvent)
            );
            let report = inv.apply(w, 0);
            // Arrival is stamped before dispatch even if the periodic tick is still pending.
            if tick_first {
                c.advance(time).unwrap();
            }
            let r = c.complete_at(time, w, report.clone());
            if !tick_first {
                c.advance(time).unwrap();
            }
            if time < 5 {
                r.unwrap();
            } else {
                assert_eq!(r, Err(Error::StaleEvent));
                retry_due(&mut c, A).unwrap();
            }
            let current = next(&c);
            assert_eq!(c.complete(w, report), Err(Error::StaleEvent));
            assert_eq!(next(&c), current);
            finish(&mut c, &mut inv);
        }
    }
}

#[test]
fn stop_supersedes_start_partial_effects_and_probe_in_either_order() {
    for phase in 0..5 {
        let (mut c, mut inv) = setup_pair();
        until(&mut c, &mut inv, Operation::Start);
        let w = next(&c);
        let mut token = None;
        if phase >= 2 {
            inv.apply(w, 0).unwrap();
            if phase >= 3 {
                c.complete(w, Ok(inv.clone())).unwrap();
                drain(&mut c, &mut inv);
                token = Some(c.begin_probe(A).unwrap());
                if phase == 4 {
                    c.finish_probe(token.unwrap(), healthy(A)).unwrap();
                }
            }
        }
        issue(&mut c, Action::Stop(A)).unwrap();
        blocked(&c);
        if phase == 1 {
            inv.apply(w, 0).unwrap();
        }
        assert_eq!(c.complete(w, Ok(inv.clone())), Err(Error::StaleEvent));
        if let Some(t) = token {
            assert_eq!(c.finish_probe(t, healthy(A)), Err(Error::StaleEvent));
        }
        drain(&mut c, &mut inv);
        assert!(inv.owned.iter().all(|r| r.kind != Kind::Engine));
        blocked(&c);
        issue(&mut c, Action::Connect(A)).unwrap();
        finish(&mut c, &mut inv);
    }
}

#[test]
fn late_stop_and_release_are_fenced_at_effect_time() {
    for (fault, op) in [
        (Fault::Engine, Operation::Stop),
        (Fault::Tun, Operation::Release),
        (Fault::Dns, Operation::Release),
    ] {
        let (mut c, mut inv) = setup_pair();
        finish(&mut c, &mut inv);
        c.fault(c.state(A).unwrap().instance, fault).unwrap();
        retry_due(&mut c, A).unwrap();
        until(&mut c, &mut inv, op);
        let old = next(&c);
        c.advance(c.now() + OP_TIMEOUT_SECS).unwrap();
        blocked(&c);
        assert!(c.state(A).unwrap().debt);
        retry_due(&mut c, A).unwrap();
        finish(&mut c, &mut inv);
        let live = inv.owned.clone();
        assert!(!live.contains(&old.target.unwrap()));
        assert_eq!(inv.apply(old, c.now()).unwrap_err(), Error::StaleEvent);
        assert_eq!(inv.owned, live);
        assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
    }
}

#[test]
fn policy_edit_cancels_only_affected_repair_and_preserves_neighbor_probe() {
    let (mut c, mut inv) = setup_pair();
    finish(&mut c, &mut inv);
    c.fault(c.state(A).unwrap().instance, Fault::Engine)
        .unwrap();
    retry_due(&mut c, A).unwrap();
    until(&mut c, &mut inv, Operation::Start);
    let w = next(&c);
    let proof = c.begin_probe(B).unwrap();
    let mut p = profile();
    p.apps.push((App::Other, A));
    issue(&mut c, Action::Replace(p)).unwrap();
    assert_eq!(c.complete(w, inv.apply(w, c.now())), Err(Error::StaleEvent));
    c.finish_probe(proof, healthy(B)).unwrap();
    blocked(&c);
    retry_due(&mut c, A).unwrap();
    finish(&mut c, &mut inv);
    assert!(!inv.owned.contains(&w.target.unwrap()));
}

#[test]
fn seeded_start_cancel_expiry_and_late_effect_traces() {
    for seed in 1..=32u64 {
        let mut rng = seed;
        let mut trace = Vec::new();
        for step in 0..128 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let phase = rng % 4;
            let op = START[(rng as usize / 4) % START.len()];
            trace.push((op, phase));
            if trace.len() > 6 {
                trace.remove(0);
            }
            let result = std::panic::catch_unwind(|| {
                let (mut c, mut inv) = setup_pair();
                until(&mut c, &mut inv, op);
                let w = next(&c);
                let saved = inv.apply(w, 0);
                match phase {
                    0 => {
                        issue(&mut c, Action::Stop(A)).unwrap();
                        drain(&mut c, &mut inv);
                        issue(&mut c, Action::Connect(A)).unwrap();
                    }
                    1 => {
                        c.advance(5).unwrap();
                        retry_due(&mut c, A).unwrap();
                    }
                    2 => {
                        c.complete_at(4, w, saved.clone()).unwrap();
                    }
                    _ => {
                        assert_eq!(c.complete(w, Err(Error::Executor)), Err(Error::Executor));
                        retry_due(&mut c, A).unwrap();
                    }
                }
                assert_eq!(c.complete(w, saved), Err(Error::StaleEvent));
                finish(&mut c, &mut inv);
            });
            assert!(result.is_ok(), "seed={seed} step={step} trace={trace:?}");
        }
    }
}

#[test]
fn early_revocation_survives_a_failed_close_and_recovery_after_takeover() {
    let (mut c, mut inv) = setup_pair();
    finish(&mut c, &mut inv);
    issue(&mut c, Action::AllowDirect(A, Group::Tree(CHROME), 20)).unwrap();
    drain(&mut c, &mut inv);
    let lease = c.state(A).unwrap().permit.unwrap();
    inv.open(lease, 1).unwrap();
    issue(&mut c, Action::Stop(A)).unwrap();
    until(&mut c, &mut inv, Operation::CloseDirect);
    let w = next(&c);
    assert_eq!(c.complete(w, Err(Error::Executor)), Err(Error::Executor));
    assert_eq!(inv.flows, 1);
    assert_eq!(inv.open(lease, 2), Err(Error::InvalidGrant));
    assert!(c.state(A).unwrap().permit.is_none());
    let (mut new, _) = setup_pair();
    let owner = next(&new).instance;
    inv.takeover(w.instance, owner, &[]).unwrap();
    assert_eq!(inv.open(lease, 2), Err(Error::InvalidGrant));
    until(&mut new, &mut inv, Operation::CloseDirect);
    assert_eq!(inv.flows, 1);
    finish(&mut new, &mut inv);
    assert_eq!(new.state(A).unwrap().resources.direct_closures, 1);
}

#[test]
fn pre_fault_command_cannot_convert_a_later_outage_into_direct() {
    let mut c = setup().unwrap();
    start_ready(&mut c, A).unwrap();
    let old = c.version();
    c.fault(c.state(A).unwrap().instance, Fault::Engine)
        .unwrap();
    assert_eq!(
        c.command(80, old, Action::AllowDirect(A, Group::Tree(CHROME), 10)),
        Err(Error::StaleVersion)
    );
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    c.command(79, old, Action::Stop(B)).unwrap();
}

#[test]
fn a_storm_of_revocations_cannot_postpone_the_same_cleanup() {
    let (mut c, mut inv) = setup_pair();
    finish(&mut c, &mut inv);
    c.revoke(A).unwrap();
    until(&mut c, &mut inv, Operation::Stop);
    let first = next(&c);
    for _ in 0..2000 {
        c.revoke(A).unwrap();
    }
    assert_eq!(next(&c), first);
    drain(&mut c, &mut inv);
    issue(&mut c, Action::Connect(A)).unwrap();
    finish(&mut c, &mut inv);
}

#[test]
fn command_prepared_before_a_failed_effect_cannot_reopen_after_repair() {
    let (mut c, mut inv) = setup_pair();
    let v = c.version();
    let w = next(&c);
    assert_eq!(
        c.complete(w, Err(Error::Observation)),
        Err(Error::Observation)
    );
    retry_due(&mut c, A).unwrap();
    finish(&mut c, &mut inv);
    assert_eq!(
        c.command(50, v, Action::AllowDirect(A, Group::Tree(CHROME), 10)),
        Err(Error::StaleVersion)
    );
}

#[test]
fn missing_direct_capability_and_response_loss_never_publish_a_permit() {
    for op in [Operation::Revoke, Operation::CloseDirect, Operation::Grant] {
        let (mut c, mut inv) = setup_pair();
        finish(&mut c, &mut inv);
        inv.missing = Some(op);
        let grant = Action::AllowDirect(A, Group::Tree(CHROME), 10);
        issue(&mut c, grant.clone()).unwrap();
        while let Some(w) = c.state(A).unwrap().work {
            if let Err(e) = c.complete(w, inv.apply(w, c.now())) {
                assert_eq!(e, Error::Unsupported);
                break;
            }
        }
        blocked(&c);
        inv.missing = None;
        c.revoke(A).unwrap();
        drain(&mut c, &mut inv);
        issue(&mut c, grant).unwrap();
        until(&mut c, &mut inv, Operation::Grant);
        let w = next(&c);
        let late = inv.apply(w, 0);
        c.advance(5).unwrap();
        assert!(c.state(A).unwrap().permit.is_none());
        blocked(&c);
        c.revoke(A).unwrap();
        assert_eq!(c.complete(w, late), Err(Error::StaleEvent));
        drain(&mut c, &mut inv);
        assert!(inv.lease.is_none());
        issue(&mut c, Action::Connect(A)).unwrap();
        finish(&mut c, &mut inv);
    }
}

#[test]
fn recovery_supersedes_a_command_prepared_before_handover() {
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    let v = c.version();
    c.recover(A).unwrap();
    let mut inv = Inventory::default();
    while let Some(w) = c.state(A).unwrap().work {
        c.complete(w, inv.apply(w, 0)).unwrap();
    }
    confirm(&mut c, A).unwrap();
    assert_eq!(
        c.command(2, v, Action::AllowDirect(A, Group::Tree(CHROME), 30)),
        Err(Error::StaleVersion)
    );
}

#[test]
fn exhausted_deferred_clock_does_not_leave_unreachable_work() {
    let (mut c, _) = setup_pair();
    c.advance(u64::MAX).unwrap();
    assert_eq!(c.revoke(A), Err(Error::Clock));
    let s = c.state(A).unwrap();
    assert!(s.debt && s.work.is_none());
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
}

#[test]
fn known_guard_failure_revokes_a_temporary_permit() {
    let (mut c, mut inv) = setup_pair();
    finish(&mut c, &mut inv);
    issue(&mut c, Action::AllowDirect(A, Group::Tree(CHROME), 20)).unwrap();
    drain(&mut c, &mut inv);
    let lease = c.state(A).unwrap().permit.unwrap();
    inv.open(lease, 0).unwrap();
    c.fault(lease.instance, Fault::Protection).unwrap();
    blocked(&c);
    drain(&mut c, &mut inv);
    assert_eq!(inv.flows, 0);
    assert!(c.timer(A).is_err());
    issue(&mut c, Action::Connect(A)).unwrap();
    finish(&mut c, &mut inv);
}

fn prepare_grant() -> (Coordinator, Inventory) {
    let (mut c, mut inv) = setup_pair();
    finish(&mut c, &mut inv);
    issue(&mut c, Action::AllowDirect(A, Group::Tree(CHROME), 20)).unwrap();
    until(&mut c, &mut inv, Operation::Grant);
    (c, inv)
}

#[test]
fn grant_requires_cleanup_capabilities_at_execution_and_confirmation() {
    for op in [Operation::Revoke, Operation::CloseDirect] {
        for after_effect in [false, true] {
            let (mut c, mut inv) = prepare_grant();
            let w = next(&c);
            let report = if after_effect {
                let mut report = inv.apply(w, 0).unwrap();
                report.missing = Some(op);
                Ok(report)
            } else {
                inv.missing = Some(op);
                inv.apply(w, 0)
            };
            assert_eq!(c.complete(w, report), Err(Error::Unsupported));
            if !after_effect {
                assert!(inv.lease.is_none());
            }
            assert!(c.state(A).unwrap().debt);
            blocked(&c);
            inv.missing = None;
            c.revoke(A).unwrap();
            drain(&mut c, &mut inv);
            assert!(inv.lease.is_none());
        }
    }
}

#[test]
fn revoked_flows_keep_their_deadline_even_after_takeover() {
    for transfer in [false, true] {
        let (mut c, mut inv) = prepare_grant();
        drain(&mut c, &mut inv);
        let permit = c.state(A).unwrap().permit.unwrap();
        inv.open(permit, 1).unwrap();
        c.revoke(A).unwrap();
        until(&mut c, &mut inv, Operation::CloseDirect);
        assert_eq!(
            c.complete(next(&c), Err(Error::Executor)),
            Err(Error::Executor)
        );
        if transfer {
            let (new, _) = setup_pair();
            inv.takeover(permit.instance, next(&new).instance, &[])
                .unwrap();
        }
        assert_eq!(inv.open(permit, 19), Err(Error::InvalidGrant));
        assert_eq!(inv.flows, 1);
        inv.expire(20);
        assert_eq!(inv.flows, 0);
        blocked(&c);
    }
}

#[test]
fn independent_expiry_during_revoke_does_not_abort_cleanup() {
    let (mut c, mut inv) = prepare_grant();
    drain(&mut c, &mut inv);
    inv.open(c.state(A).unwrap().permit.unwrap(), 19).unwrap();
    c.advance(19).unwrap();
    c.revoke(A).unwrap();
    until(&mut c, &mut inv, Operation::Revoke);
    inv.expire(20);
    c.advance(20).unwrap();
    drain(&mut c, &mut inv);
    assert!(!c.state(A).unwrap().debt);
    assert_eq!(inv.flows, 0);
    blocked(&c);
}

#[test]
fn expired_first_inspection_cannot_claim_the_adapter() {
    let (old, mut inv) = setup_pair();
    let w = next(&old);
    assert_eq!(inv.apply(w, OP_TIMEOUT_SECS).unwrap_err(), Error::Timeout);
    let (mut fresh, _) = setup_pair();
    finish(&mut fresh, &mut inv);
}

#[test]
fn takeover_rejects_ambiguous_survivors_before_rebinding_any_resource() {
    let (mut old, mut inv) = setup_pair();
    finish(&mut old, &mut inv);
    let previous = old.state(A).unwrap().instance;
    let (fresh, _) = setup_pair();
    let new = next(&fresh).instance;
    let survivors: Vec<_> = inv.owned.iter().copied().collect();
    for conflict in [
        survivors[0],
        Resource {
            instance: new,
            kind: survivors[0].kind,
        },
    ] {
        let original = inv.owned.clone();
        inv.foreign.insert(conflict);
        assert_eq!(
            inv.takeover(previous, new, &survivors),
            Err(Error::UnknownOwner)
        );
        assert_eq!(inv.owned, original);
        inv.foreign.remove(&conflict);
    }
    inv.takeover(previous, new, &survivors).unwrap();
}

#[test]
fn lost_takeover_inspection_preserves_verified_survivors_on_retry() {
    let (mut old, mut inv) = setup_pair();
    finish(&mut old, &mut inv);
    let mut fresh = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut fresh).unwrap();
    fresh.recover(A).unwrap();
    let w = next(&fresh);
    let survivors: Vec<_> = inv.owned.iter().copied().collect();
    inv.takeover(old.state(A).unwrap().instance, w.instance, &survivors)
        .unwrap();
    let late = inv.apply(w, 0);
    let original = inv.owned.clone();
    fresh.advance(OP_TIMEOUT_SECS).unwrap();
    retry_due(&mut fresh, A).unwrap();
    assert_eq!(fresh.complete(w, late), Err(Error::StaleEvent));
    for expected in [Operation::Inspect, Operation::Verify] {
        let work = next(&fresh);
        assert_eq!(work.operation, expected);
        assert!(matches!(fresh.decide(process(CHROME)), Decision::Block(_)));
        fresh.complete(work, inv.apply(work, fresh.now())).unwrap();
    }
    assert_eq!(inv.owned, original);
    confirm(&mut fresh, A).unwrap();
    assert_eq!(fresh.decide(process(CHROME)), Decision::Via(A, Path::Tree));
}

#[test]
fn interrupted_stop_cannot_reuse_a_failed_engine_on_reconnect() {
    let (mut c, mut inv) = setup_pair();
    finish(&mut c, &mut inv);
    let engine = c.state(A).unwrap().instance;
    c.resource_lost(engine, Fault::Engine).unwrap();
    c.revoke(A).unwrap();
    until(&mut c, &mut inv, Operation::Stop);
    let w = next(&c);
    assert_eq!(c.complete(w, Err(Error::Executor)), Err(Error::Executor));
    issue(&mut c, Action::Connect(A)).unwrap();
    finish(&mut c, &mut inv);
    assert!(!inv.owned.contains(&w.target.unwrap()));
    assert_eq!(c.state(A).unwrap().resources.starts, 2);
    assert_eq!(
        c.resource_lost(engine, Fault::Engine),
        Err(Error::StaleEvent)
    );
}
