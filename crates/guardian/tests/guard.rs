use guardian::{adapters::*, domain::*, guard::*, runtime::*, scenario::*};
use std::sync::{atomic::AtomicU64, Arc};
use std::time::Duration;

const WEB: Binding = Binding {
    group: Group::Tree(CHROME),
    generation: 7,
};
const EDITOR: Binding = Binding {
    group: Group::Tree(IDE),
    generation: 12,
};
const OTHER: Binding = Binding {
    group: Group::Tree(FIREFOX),
    generation: 3,
};
const LIMIT: Duration = Duration::from_secs(3);

fn controller() -> Coordinator {
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    c
}

fn active(c: &Coordinator, route: RouteId) -> Work {
    c.state(route).unwrap().work.unwrap()
}

fn evidence(w: Work, state: GuardState) -> GuardEvidence {
    GuardEvidence::policy(w.binding.unwrap(), state)
}

fn report(w: Work) -> Inventory {
    Inventory::guard_report(w, evidence(w, GuardState::Confirmed)).unwrap()
}

fn status(c: &Coordinator, binding: Binding) -> GuardStatus {
    c.guard(A, binding.group).unwrap().unwrap()
}

fn cleanup(w: Work) -> Inventory {
    let mut proof = evidence(w, GuardState::Confirmed);
    proof.effects = RevocationResult {
        new_connections_blocked: Some(true),
        old_path_blocked: Some(true),
        transport_closed: Some(true),
        resource_destroyed: Some(true),
    };
    Inventory::guard_report(w, proof).unwrap()
}

#[test]
fn repeated_request_does_not_move_the_deadline_or_repeat_the_effect() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    let w = active(&c, A);
    let version = c.version();
    c.advance(2).unwrap();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    assert_eq!(active(&c, A), w);
    c.complete(w, Ok(report(w))).unwrap();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    assert!(c.state(A).unwrap().work.is_none());
    assert_eq!(c.version(), version);
    assert_eq!(c.complete(w, Ok(report(w))), Err(Error::StaleEvent));
}

#[test]
fn policy_confirmation_cannot_settle_revocation_or_attest_the_route() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Revoke).unwrap();
    let w = active(&c, A);
    c.complete(w, Ok(report(w))).unwrap();
    assert!(c.state(A).unwrap().debt);
    assert_ne!(c.state(A).unwrap().protection, Protection::Confirmed);
    c.request_guard(A, WEB, Operation::Inspect).unwrap();
    let read = active(&c, A);
    c.complete(read, Ok(report(read))).unwrap();
    assert!(c.state(A).unwrap().debt);
}

#[test]
fn groups_share_one_executor_without_replacing_its_current_work() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    let first = active(&c, A);
    c.request_guard(A, EDITOR, Operation::Guard).unwrap();
    assert_eq!(active(&c, A), first);
    c.complete(first, Err(Error::Executor)).unwrap_err();
    let second = active(&c, A);
    assert_eq!(second.binding, Some(EDITOR));
    assert_eq!(second.instance, first.instance);
    assert!(second.sequence > first.sequence);
    c.complete(second, Ok(report(second))).unwrap();
    assert!(c.state(A).unwrap().debt);
}

#[test]
fn stop_supersedes_install_even_after_exit_and_reuse_of_the_root() {
    let mut c = controller();
    c.request_guard(A, EDITOR, Operation::Guard).unwrap();
    let first = active(&c, A);
    c.exit(IDE).unwrap();
    let reused = ProcessId {
        generation: 2,
        launch: 44,
        ..IDE
    };
    c.register(reused, App::Git, Origin::External).unwrap();
    c.register(pid(80), App::Python, Origin::Child(IDE_GIT))
        .unwrap();
    issue(&mut c, Action::Stop(A)).unwrap();
    let revoke = active(&c, A);
    assert_eq!(revoke.operation, Operation::Revoke);
    assert_eq!(revoke.binding, Some(EDITOR));
    c.revoke(A).unwrap();
    assert_eq!(c.complete(first, Ok(report(first))), Err(Error::StaleEvent));
    assert_eq!(active(&c, A), revoke);
    assert!(matches!(c.decide(process(pid(80))), Decision::Block(_)));
    assert_eq!(c.decide(process(reused)), Decision::Direct(Direct::Unbound));
}

#[test]
fn a_report_with_another_identity_does_not_consume_current_work() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    let w = active(&c, A);
    let mut old = w;
    old.sequence += 1;
    assert_eq!(c.complete(w, Ok(report(old))), Err(Error::StaleEvent));
    assert_eq!(active(&c, A), w);
}

#[test]
fn ambiguous_guard_inventory_cannot_confirm_a_barrier() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    let w = active(&c, A);
    let mut mixed = report(w);
    mixed.foreign.insert(Resource {
        instance: w.instance,
        kind: Kind::Dns,
    });
    assert_eq!(c.complete(w, Ok(mixed)), Err(Error::Observation));
    assert!(c.state(A).unwrap().debt);
}

#[test]
fn attaching_service_invalidates_detached_guard_proof() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    let w = active(&c, A);
    c.complete(w, Ok(report(w))).unwrap();
    let mut service = Service::start(c, Clock::Manual(Arc::new(AtomicU64::new(0))), |_| {
        Box::new(Inventory::default())
    })
    .unwrap();
    let s = service.state(A).unwrap();
    assert!(s.work.is_some() || s.error == Some(Error::Unsupported));
    assert_ne!(s.protection, Protection::Confirmed);
    let status = service.guard(A, WEB.group).unwrap().unwrap();
    assert_eq!(status.operation, Operation::Inspect);
    assert!(status.work.unwrap().sequence > w.sequence);
    assert!(status.debt);
    service.shutdown(LIMIT).unwrap();
}

#[test]
fn rule_change_for_an_unrelated_route_keeps_active_bindings() {
    let mut c = controller();
    c.request_guard(B, OTHER, Operation::Guard).unwrap();
    let before = *c.state(B).unwrap();
    let mut p = profile();
    p.apps.push((App::Other, A));
    issue(&mut c, Action::Replace(p)).unwrap();
    assert_eq!(*c.state(B).unwrap(), before);
}

#[test]
fn every_work_field_and_the_embedded_report_must_agree() {
    let mut c = controller();
    let mut prior = controller();
    for owner in [&mut c, &mut prior] {
        owner.request_guard(A, WEB, Operation::Guard).unwrap();
    }
    let w = active(&c, A);
    let before = *c.state(A).unwrap();
    let pending = status(&c, WEB);
    for other in [
        active(&prior, A),
        Work {
            binding: Some(EDITOR),
            ..w
        },
        Work {
            binding: Some(Binding {
                generation: 6,
                ..WEB
            }),
            ..w
        },
        Work {
            operation: Operation::Revoke,
            ..w
        },
        Work {
            sequence: w.sequence + 1,
            ..w
        },
        Work {
            deadline: w.deadline + 1,
            ..w
        },
        Work {
            revision: w.revision + 1,
            ..w
        },
        {
            let mut other = w;
            other.instance.route = B;
            other
        },
        {
            let mut other = w;
            other.instance.generation += 1;
            other
        },
    ] {
        assert_eq!(c.complete(other, Ok(report(other))), Err(Error::StaleEvent));
        assert_eq!(c.complete(w, Ok(report(other))), Err(Error::StaleEvent));
        assert_eq!(*c.state(A).unwrap(), before);
        assert_eq!(status(&c, WEB), pending);
    }
    c.complete(w, Ok(report(w))).unwrap();
    assert_eq!(status(&c, WEB).evidence, evidence(w, GuardState::Confirmed));
    assert_eq!(status(&c, WEB).work, Some(w));
}

#[test]
fn a_guard_response_cannot_cancel_a_neighbors_transport_inspection() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    issue(&mut c, Action::Connect(B)).unwrap();
    let before = *c.state(B).unwrap();
    assert_eq!(
        c.complete(active(&c, B), Ok(report(active(&c, A)))),
        Err(Error::StaleEvent)
    );
    assert_eq!(*c.state(B).unwrap(), before);
}

#[test]
fn lost_reply_requires_fresh_inspection_and_never_extends_the_deadline() {
    for at in [OP_TIMEOUT_SECS, OP_TIMEOUT_SECS + 1] {
        let mut c = controller();
        c.request_guard(A, WEB, Operation::Guard).unwrap();
        let lost = active(&c, A);
        c.request_guard(A, EDITOR, Operation::Guard).unwrap();
        assert_eq!(status(&c, EDITOR).evidence.state, GuardState::Requested);
        assert!(status(&c, EDITOR).work.is_none());
        assert_eq!(
            c.complete_at(at, lost, Ok(report(lost))),
            Err(Error::StaleEvent)
        );
        let timeout = status(&c, WEB);
        assert_eq!(timeout.error, Some(Error::Timeout));
        assert_eq!(timeout.evidence.state, GuardState::Unknown);
        assert!(timeout.debt);
        let second = active(&c, A);
        assert_eq!(second.binding, Some(EDITOR));
        assert_eq!(second.deadline, u128::from(at + OP_TIMEOUT_SECS));
        assert_eq!(
            c.request_guard(A, WEB, Operation::Guard),
            Err(Error::WrongState)
        );
        c.request_guard(A, WEB, Operation::Inspect).unwrap();
        c.complete(second, Ok(report(second))).unwrap();
        let read = active(&c, A);
        assert_eq!(status(&c, WEB).evidence.state, GuardState::Inspecting);
        assert_eq!(c.complete(lost, Ok(cleanup(lost))), Err(Error::StaleEvent));
        c.complete(read, Ok(cleanup(read))).unwrap();
        assert!(!c.state(A).unwrap().debt);
        assert_eq!(c.state(A).unwrap().error, None);
        c.request_guard(A, WEB, Operation::Inspect).unwrap();
        assert!(active(&c, A).sequence > read.sequence);
    }
}

#[test]
fn partial_negative_and_unknown_effects_are_never_merged_across_reports() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Revoke).unwrap();
    for (state, effects, expected) in [
        (
            GuardState::Confirmed,
            RevocationResult {
                new_connections_blocked: Some(true),
                old_path_blocked: Some(true),
                ..Default::default()
            },
            GuardState::Partial,
        ),
        (
            GuardState::Confirmed,
            RevocationResult {
                transport_closed: Some(true),
                resource_destroyed: Some(true),
                ..Default::default()
            },
            GuardState::Partial,
        ),
        (
            GuardState::Confirmed,
            RevocationResult {
                old_path_blocked: Some(false),
                ..Default::default()
            },
            GuardState::Violation,
        ),
        (
            GuardState::Confirmed,
            RevocationResult {
                resource_destroyed: Some(false),
                ..Default::default()
            },
            GuardState::CleanupIncomplete,
        ),
        (
            GuardState::Unknown,
            RevocationResult {
                old_path_blocked: Some(true),
                ..Default::default()
            },
            GuardState::Unknown,
        ),
        (
            GuardState::CleanupIncomplete,
            RevocationResult::default(),
            GuardState::CleanupIncomplete,
        ),
    ] {
        let w = active(&c, A);
        let proof = GuardEvidence {
            binding: WEB,
            state,
            effects,
        };
        c.complete(w, Inventory::guard_report(w, proof)).unwrap();
        let observed = status(&c, WEB);
        assert_eq!(observed.evidence.state, expected);
        assert_eq!(observed.evidence.effects, effects);
        assert!(observed.debt && c.state(A).unwrap().debt);
        assert_eq!(observed.error, Some(Error::Observation));
        assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
        c.request_guard(A, WEB, Operation::Inspect).unwrap();
    }
    let w = active(&c, A);
    c.complete(w, Ok(cleanup(w))).unwrap();
    assert!(!status(&c, WEB).debt);
    assert!(status(&c, WEB).evidence.effects.complete());
    assert_eq!(c.begin_probe(A), Err(Error::WrongState));
    assert_eq!(issue(&mut c, Action::Connect(A)), Err(Error::Unsupported));
    assert_eq!(
        issue(&mut c, Action::AllowDirect(A, WEB.group, 30)),
        Err(Error::Unsupported)
    );
}

#[test]
fn new_binding_generation_requires_cleanup_and_preserves_instance_and_neighbors() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    let initial = active(&c, A);
    let next = Binding {
        generation: u64::MAX,
        ..WEB
    };
    assert_eq!(
        c.request_guard(A, next, Operation::Guard),
        Err(Error::WrongState)
    );
    c.complete(initial, Ok(report(initial))).unwrap();
    assert_eq!(
        c.request_guard(A, next, Operation::Guard),
        Err(Error::WrongState)
    );
    c.request_guard(A, EDITOR, Operation::Guard).unwrap();
    let other = active(&c, A);
    c.complete(other, Ok(report(other))).unwrap();
    let before = status(&c, EDITOR);
    c.request_guard(A, WEB, Operation::Revoke).unwrap();
    let revoke = active(&c, A);
    c.complete(revoke, Ok(cleanup(revoke))).unwrap();
    c.request_guard(A, next, Operation::Guard).unwrap();
    let new = active(&c, A);
    assert_eq!(new.binding, Some(next));
    assert_eq!(new.instance, initial.instance);
    assert_eq!(
        c.request_guard(A, WEB, Operation::Revoke),
        Err(Error::StaleEvent)
    );
    assert_eq!(
        c.complete(initial, Ok(report(initial))),
        Err(Error::StaleEvent)
    );
    assert_eq!(active(&c, A), new);
    assert_eq!(status(&c, EDITOR), before);
}

#[test]
fn restart_replaces_every_pending_or_completed_group_with_inspection() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    let first = active(&c, A);
    c.complete(first, Ok(report(first))).unwrap();
    c.request_guard(A, EDITOR, Operation::Revoke).unwrap();
    let cancelled = active(&c, A);
    c.restart().unwrap();
    assert_eq!(
        c.complete(cancelled, Ok(cleanup(cancelled))),
        Err(Error::StaleEvent)
    );
    let mut seen = Vec::new();
    for _ in 0..2 {
        let inspect = active(&c, A);
        assert_eq!(inspect.operation, Operation::Inspect);
        assert!(inspect.sequence > cancelled.sequence);
        let binding = inspect.binding.unwrap();
        assert!(status(&c, binding).debt);
        seen.push(binding);
        c.complete(inspect, Ok(cleanup(inspect))).unwrap();
    }
    assert!(seen.contains(&WEB) && seen.contains(&EDITOR));
    assert!(c.state(A).unwrap().work.is_none());
    assert!(!c.state(A).unwrap().debt);
}

#[test]
fn binding_requires_the_controlled_root_even_when_only_descendants_survive() {
    let mut c = controller();
    c.exit(IDE).unwrap();
    c.exit(TERMINAL).unwrap();
    c.register(pid(81), App::Node, Origin::Child(IDE_GIT))
        .unwrap();
    c.exit(IDE_GIT).unwrap();
    c.request_guard(A, EDITOR, Operation::Guard).unwrap();
    assert_eq!(active(&c, A).binding, Some(EDITOR));
    c.exit(pid(81)).unwrap();
    c.request_guard(A, EDITOR, Operation::Revoke).unwrap();
    assert_eq!(active(&c, A).operation, Operation::Revoke);
    let mut c = controller();
    c.register(pid(90), App::Git, Origin::Controlled).unwrap();
    c.register(pid(91), App::Chrome, Origin::Child(pid(90)))
        .unwrap();
    c.exit(pid(90)).unwrap();
    for group in [
        Group::Tree(pid(90)),
        Group::Tree(pid(91)),
        Group::Tree(IDE_GIT),
        Group::Tree(GIT),
        OTHER.group,
        Group::Docker,
    ] {
        assert_eq!(
            c.request_guard(
                A,
                Binding {
                    group,
                    generation: 1
                },
                Operation::Guard
            ),
            Err(Error::UnknownOwner)
        );
    }
    assert_eq!(
        c.request_guard(
            A,
            Binding {
                generation: 0,
                ..WEB
            },
            Operation::Guard
        ),
        Err(Error::UnknownOwner)
    );
    assert_eq!(
        c.request_guard(RouteId('Z'), WEB, Operation::Inspect),
        Err(Error::UnknownRoute)
    );
    assert!(c.state(A).unwrap().work.is_none());
    c.request_guard(
        C,
        Binding {
            group: Group::Docker,
            generation: 1,
        },
        Operation::Guard,
    )
    .unwrap();
}

#[test]
fn unsupported_commands_and_malformed_or_unowned_reports_fail_closed() {
    assert_eq!(
        setup().unwrap().request_guard(A, WEB, Operation::Guard),
        Err(Error::Unsupported)
    );
    let mut c = controller();
    assert_eq!(
        c.request_guard(A, WEB, Operation::Grant),
        Err(Error::Unsupported)
    );
    issue(&mut c, Action::Connect(A)).unwrap();
    let before = *c.state(A).unwrap();
    assert_eq!(
        c.request_guard(A, WEB, Operation::Inspect),
        Err(Error::WrongState)
    );
    assert_eq!(*c.state(A).unwrap(), before);
    for mode in 0..6 {
        let mut c = controller();
        c.request_guard(A, WEB, Operation::Guard).unwrap();
        let w = active(&c, A);
        let mut inv = report(w);
        let mut expected = Error::Observation;
        match mode {
            0 => {
                inv.unknown = true;
                expected = Error::UnknownOwner;
            }
            1 => inv.guarded = true,
            2 => inv.flows = 1,
            3 => inv.missing = Some(Operation::Inspect),
            4 => inv = Inventory::default(),
            _ => inv = Inventory::guard_report(w, evidence(w, GuardState::Installing)).unwrap(),
        }
        assert_eq!(c.complete(w, Ok(inv)), Err(expected));
        let failed = status(&c, WEB);
        assert_eq!(failed.error, Some(expected));
        assert_eq!(failed.evidence.state, GuardState::Unknown);
        assert!(failed.debt);
    }
}

#[test]
fn guard_inventory_is_never_a_transport_adapter_or_a_direct_permit() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    let w = active(&c, A);
    let lease = Lease {
        instance: w.instance,
        group: WEB.group,
        until: 5,
    };
    let proof = evidence(w, GuardState::Confirmed);
    assert!(
        Inventory::guard_report(w, GuardEvidence::policy(EDITOR, GuardState::Confirmed)).is_err()
    );
    for invalid in [
        Work { binding: None, ..w },
        Work {
            lease: Some(lease),
            ..w
        },
        Work {
            operation: Operation::Grant,
            ..w
        },
        Work {
            target: Some(Resource {
                instance: w.instance,
                kind: Kind::Engine,
            }),
            ..w
        },
    ] {
        assert!(Inventory::guard_report(invalid, proof).is_err());
    }
    let mut inv = report(w);
    inv.lease = Some(lease);
    inv.guarded = true;
    assert_eq!(inv.open(lease, 0), Err(Error::Unsupported));
    assert_eq!(
        inv.apply(Work { binding: None, ..w }, 0).unwrap_err(),
        Error::Unsupported
    );
    assert_eq!(
        Inventory::default().apply(w, 0).unwrap_err(),
        Error::Unsupported
    );
    let mut other = controller();
    other.request_guard(A, WEB, Operation::Guard).unwrap();
    assert_eq!(
        inv.takeover(w.instance, active(&other, A).instance, &[]),
        Err(Error::Unsupported)
    );
}

#[test]
fn last_tick_ends_the_active_barrier_and_rejects_unreachable_work() {
    let mut c = controller();
    c.advance(u64::MAX - 1).unwrap();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    c.request_guard(A, EDITOR, Operation::Guard).unwrap();
    let w = active(&c, A);
    assert_eq!(w.deadline, u128::from(u64::MAX));
    c.advance(u64::MAX).unwrap();
    assert_eq!(status(&c, WEB).error, Some(Error::Timeout));
    assert_eq!(status(&c, EDITOR).error, Some(Error::Clock));
    assert!(c.state(A).unwrap().work.is_none());
    assert_eq!(c.complete(w, Ok(report(w))), Err(Error::StaleEvent));
    assert_eq!(c.revoke(A), Err(Error::Clock));
    assert!(c.state(A).unwrap().debt);
}

#[test]
fn scoped_revoke_and_route_stop_coalesce_without_postponing_cleanup() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    c.request_guard(A, EDITOR, Operation::Guard).unwrap();
    let install = active(&c, A);
    assert_eq!(
        c.request_guard(A, WEB, Operation::Inspect),
        Err(Error::Busy)
    );
    c.request_guard(A, EDITOR, Operation::Revoke).unwrap();
    assert_eq!(active(&c, A), install);
    assert_eq!(status(&c, EDITOR).operation, Operation::Revoke);
    c.revoke(A).unwrap();
    for binding in [WEB, EDITOR] {
        let w = active(&c, A);
        assert_eq!((w.binding, w.operation), (Some(binding), Operation::Revoke));
        for _ in 0..10 {
            c.revoke(A).unwrap();
            assert_eq!(active(&c, A), w);
        }
        c.complete(w, Ok(cleanup(w))).unwrap();
    }
    assert!(c.state(A).unwrap().work.is_none());
    assert!(!c.state(A).unwrap().debt);
}

#[test]
fn replacing_a_bound_rule_cannot_drop_a_group_or_its_debt() {
    let mut c = controller();
    c.request_guard(A, WEB, Operation::Guard).unwrap();
    let w = active(&c, A);
    c.complete(w, Err(Error::Adapter(Operation::Guard)))
        .unwrap_err();
    let before = status(&c, WEB);
    let mut p = profile();
    p.apps.retain(|(app, _)| *app != App::Chrome);
    assert_eq!(issue(&mut c, Action::Replace(p)), Err(Error::WrongState));
    assert_eq!(status(&c, WEB), before);
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
}

// Channels establish the order. Only the test watchdog uses wall time.
struct Held(std::sync::mpsc::Sender<Work>);

impl Adapter for Held {
    fn execute(&mut self, w: Work, ctx: &Context<'_>) -> Result<Inventory, Error> {
        self.0.send(w).map_err(|_| Error::Executor)?;
        if w.operation == Operation::Revoke {
            return Ok(cleanup(w));
        }
        wait(|| ctx.cancelled());
        self.0.send(w).map_err(|_| Error::Executor)?;
        // Deliberately late positive reply from the cancelled effect.
        Ok(report(w))
    }
}

fn wait(mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < LIMIT, "service did not make progress");
        std::thread::yield_now();
    }
}

#[test]
fn held_guard_preserves_neighbor_transport_and_serializes_local_revokes() {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut service = Service::start(
        controller(),
        Clock::Manual(Arc::new(AtomicU64::new(0))),
        |id| {
            if id == A {
                Box::new(Held(tx.clone()))
            } else {
                Box::new(Inventory::default())
            }
        },
    )
    .unwrap();
    assert_eq!(service.executors(), 3);
    service.request_guard(A, WEB, Operation::Guard).unwrap();
    let held = rx.recv_timeout(LIMIT).unwrap();
    service.exit(IDE).unwrap();
    service
        .register(pid(80), App::Python, Origin::Child(IDE_GIT))
        .unwrap();
    assert!(matches!(
        service.decide(process(pid(80))),
        Ok(Decision::Block(_))
    ));
    service.request_guard(A, EDITOR, Operation::Revoke).unwrap();
    service
        .command(1, service.version().unwrap(), Action::Connect(B))
        .unwrap();
    wait(|| service.state(B).unwrap().work.is_none());
    service
        .finish_probe(service.begin_probe(B).unwrap(), healthy(B))
        .unwrap();
    let neighbor = service.state(B).unwrap();
    assert_eq!(
        service.decide(process(FIREFOX)),
        Ok(Decision::Via(B, Path::Tree))
    );
    assert_eq!(service.state(A).unwrap().work, Some(held));
    service.request_guard(A, WEB, Operation::Revoke).unwrap();
    assert_eq!(rx.recv_timeout(LIMIT).unwrap(), held);
    for binding in [WEB, EDITOR] {
        let w = rx.recv_timeout(LIMIT).unwrap();
        assert_eq!((w.binding, w.operation), (Some(binding), Operation::Revoke));
        wait(|| {
            service
                .guard(A, binding.group)
                .unwrap()
                .unwrap()
                .evidence
                .effects
                .complete()
        });
    }
    assert_eq!(service.state(B).unwrap(), neighbor);
    assert!(matches!(
        service.decide(process(CHROME)),
        Ok(Decision::Block(_))
    ));
    service.shutdown(LIMIT).unwrap();
}

#[test]
fn shutdown_cancels_the_adapter_and_closes_guard_access() {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut service = Service::start(
        controller(),
        Clock::Manual(Arc::new(AtomicU64::new(0))),
        |_| Box::new(Held(tx.clone())),
    )
    .unwrap();
    service.request_guard(A, WEB, Operation::Guard).unwrap();
    let held = rx.recv_timeout(LIMIT).unwrap();
    service.shutdown(LIMIT).unwrap();
    assert_eq!(rx.recv_timeout(LIMIT).unwrap(), held);
    assert_eq!(service.executors(), 0);
    assert_eq!(service.guard(A, WEB.group), Err(Error::Executor));
    assert_eq!(
        service.request_guard(A, WEB, Operation::Inspect),
        Err(Error::Executor)
    );
}

struct Scripted(std::sync::mpsc::Sender<Work>);

impl Adapter for Scripted {
    fn execute(&mut self, w: Work, _: &Context<'_>) -> Result<Inventory, Error> {
        self.0.send(w).map_err(|_| Error::Executor)?;
        match w.operation {
            Operation::Guard => Ok(report(Work {
                sequence: w.sequence + 1,
                ..w
            })),
            Operation::Revoke => Err(Error::Adapter(Operation::Revoke)),
            _ => Ok(cleanup(w)),
        }
    }
}

#[test]
fn stale_adapter_reply_is_not_reexecuted_and_an_independent_route_recovers() {
    use std::sync::atomic::Ordering;
    let now = Arc::new(AtomicU64::new(0));
    let (tx, rx) = std::sync::mpsc::channel();
    let mut service = Service::start(controller(), Clock::Manual(now.clone()), |_| {
        Box::new(Scripted(tx.clone()))
    })
    .unwrap();
    service.request_guard(A, WEB, Operation::Guard).unwrap();
    let stale = rx.recv_timeout(LIMIT).unwrap();
    service.request_guard(B, OTHER, Operation::Revoke).unwrap();
    let failed = rx.recv_timeout(LIMIT).unwrap();
    assert_eq!(failed.binding, Some(OTHER));
    wait(|| service.state(B).unwrap().work.is_none());
    assert_eq!(
        service.guard(B, OTHER.group).unwrap().unwrap().error,
        Some(Error::Adapter(Operation::Revoke))
    );
    service.request_guard(B, OTHER, Operation::Inspect).unwrap();
    assert_eq!(
        rx.recv_timeout(LIMIT).unwrap().operation,
        Operation::Inspect
    );
    wait(|| service.state(B).unwrap().work.is_none());
    let neighbor = service.state(B).unwrap();
    assert!(!neighbor.debt);
    assert_eq!(service.state(A).unwrap().work, Some(stale));
    now.store(OP_TIMEOUT_SECS, Ordering::Release);
    assert_eq!(service.state(A).unwrap().error, Some(Error::Timeout));
    assert_eq!(service.state(B).unwrap(), neighbor);
    service.shutdown(LIMIT).unwrap();
    assert!(rx.try_recv().is_err());
}
