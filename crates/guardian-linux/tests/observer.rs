use guardian::{
    adapters::{Kind, Resource, Work},
    domain::*,
    runtime::Coordinator,
    scenario::*,
};
use guardian_linux::*;
use std::{process::Command, time::Duration};

const BIN: &str = env!("CARGO_BIN_EXE_ng-linux");
const LIMIT: Duration = Duration::from_secs(3);

fn instance() -> Instance {
    let mut instance = Coordinator::deferred(profile())
        .unwrap()
        .state(A)
        .unwrap()
        .instance;
    instance.generation = 1;
    instance
}

fn work(instance: Instance, operation: Operation, sequence: u64) -> Work {
    Work {
        instance,
        operation,
        sequence,
        revision: sequence.into(),
        deadline: 10,
        binding: None,
        lease: None,
        target: (operation != Operation::Inspect).then_some(Resource {
            instance,
            kind: Kind::Engine,
        }),
    }
}

fn prepare(inv: &mut ResourceInventory, i: Instance) -> (ResourceId, Work) {
    let id = inv.next_id().unwrap();
    inv.register(
        id,
        ResourceKind::Route(Kind::Engine),
        ResourceOwner::route(i),
    )
    .unwrap();
    let w = work(i, Operation::Start, 1);
    inv.begin(id, w, 0).unwrap();
    (id, w)
}

fn helper() -> Command {
    let mut cmd = Command::new(BIN);
    cmd.arg("__engine");
    cmd
}

#[test]
fn running_child_has_a_stable_birth_and_only_engine_evidence() {
    let mut inv = ResourceInventory::default();
    let (id, w) = prepare(&mut inv, instance());
    let mut engine = ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()).unwrap();
    let first = engine.observe(&inv, w, 0).unwrap();
    assert_eq!(first.state, ProcessState::Running);
    assert_eq!(first.identity.pid, engine.pid());
    assert!(first.identity.start_ticks.is_some());
    assert_eq!(first.observation.guard, None);
    assert_eq!(first.observation.presence, Presence::Present);
    assert_eq!(engine.observe(&inv, w, 0).unwrap(), first);
    assert_eq!(
        inv.reconcile(&first.observation, 0),
        inv.apply(&first.observation, 0)
    );
    assert_eq!(inv.apply(&first.observation, 0).outcome, Outcome::Stale);
    assert!(!inv.get(id).unwrap().policy_confirmed());
    assert_eq!(engine.poll(), ProcessState::Running);
}

#[test]
fn stop_wait_and_repeat_observe_reap_the_same_child() {
    let mut inv = ResourceInventory::default();
    let (id, w) = prepare(&mut inv, instance());
    let mut child = ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()).unwrap();
    inv.apply(&child.observe(&inv, w, 0).unwrap().observation, 0);
    let stop = work(w.instance, Operation::Stop, 2);
    inv.begin(id, stop, 0).unwrap();
    child.request_exit(&inv, stop, 0).unwrap();
    assert!(child.wait_for_exit(LIMIT).unwrap().success());
    let gone = child.observe(&inv, stop, 0).unwrap();
    assert!(matches!(gone.state,ProcessState::Exited(s) if s.success()));
    assert_eq!(child.observe(&inv, stop, 0).unwrap(), gone);
    assert_eq!(gone.observation.presence, Presence::Absent);
    assert_eq!(inv.apply(&gone.observation, 0).outcome, Outcome::Matches);
    inv.retire(id, ResourceOwner::route(w.instance)).unwrap();
    assert!(matches!(
        child.observe(&inv, stop, 0),
        Err(RegistryError::UnknownResource)
    ));
}

#[test]
fn failed_second_spawn_preserves_first_until_owner_drops_it() {
    let mut inv = ResourceInventory::default();
    let (id, w) = prepare(&mut inv, instance());
    let pid;
    {
        let mut child = ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()).unwrap();
        pid = child.pid();
        let before = inv.get(id).unwrap().clone();
        let mut b = w.instance;
        b.route = B;
        let (other, next) = prepare(&mut inv, b);
        let mut invalid = Command::new("/proc/self/exe/nonexistent");
        assert!(matches!(
            ManagedEngine::spawn(&mut inv, other, next, 0, &mut invalid),
            Err(LaunchError::Spawn(_))
        ));
        let failed = inv.get(other).unwrap();
        assert_eq!(failed.lifecycle, Lifecycle::Unknown);
        assert!(failed.debt && failed.confirmed.is_none());
        assert_eq!(&before, inv.get(id).unwrap());
        assert_eq!(child.poll(), ProcessState::Running);
    }
    assert!(!std::path::Path::new(&format!("/proc/{pid}"))
        .try_exists()
        .unwrap());
}

#[test]
fn unknown_expired_and_duplicate_launch_are_denied() {
    let mut inv = ResourceInventory::default();
    let i = instance();
    let id = inv.next_id().unwrap();
    let w = work(i, Operation::Start, 1);
    assert!(matches!(
        ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()),
        Err(LaunchError::Registry(RegistryError::UnknownResource))
    ));
    let (id, w) = prepare(&mut inv, i);
    assert!(matches!(
        ManagedEngine::spawn(&mut inv, id, w, 10, &mut helper()),
        Err(LaunchError::Registry(RegistryError::Expired))
    ));
    let mut engine = ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()).unwrap();
    assert!(matches!(
        ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()),
        Err(LaunchError::Registry(RegistryError::InUse))
    ));
    assert_eq!(engine.observe(&inv, w, 10), Err(RegistryError::Expired));
    assert_eq!(
        engine.wait_for_exit(Duration::ZERO).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(engine.poll(), ProcessState::Running);
}

#[test]
fn same_logical_work_in_another_registry_cannot_authorize_a_child() {
    let mut inv = ResourceInventory::default();
    let mut other = ResourceInventory::default();
    let (id, w) = prepare(&mut inv, instance());
    assert_eq!(prepare(&mut other, w.instance), (id, w));
    let mut engine = ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()).unwrap();
    let mut second = ManagedEngine::spawn(&mut other, id, w, 0, &mut helper()).unwrap();
    assert_eq!(
        engine.observe(&other, w, 0),
        Err(RegistryError::OwnerConflict)
    );
    other.apply(&second.observe(&other, w, 0).unwrap().observation, 0);
    let stop = work(w.instance, Operation::Stop, 2);
    other.begin(id, stop, 0).unwrap();
    assert_eq!(
        engine.request_exit(&other, stop, 0),
        Err(RegistryError::OwnerConflict)
    );
    assert_eq!(engine.poll(), ProcessState::Running);
    assert_eq!(second.poll(), ProcessState::Running);
}

#[test]
fn lost_result_needs_new_inspection_of_the_same_child() {
    let mut inv = ResourceInventory::default();
    let (id, w) = prepare(&mut inv, instance());
    let mut engine = ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()).unwrap();
    let lost = engine.observe(&inv, w, 0).unwrap();
    inv.mark_lost(id, w).unwrap();
    assert!(inv.get(id).unwrap().debt);
    let inspect = work(w.instance, Operation::Inspect, 2);
    inv.begin(id, inspect, 0).unwrap();
    assert_eq!(inv.apply(&lost.observation, 0).outcome, Outcome::Stale);
    let fresh = engine.observe(&inv, inspect, 0).unwrap();
    assert_eq!(fresh.identity, lost.identity);
    assert_eq!(inv.apply(&fresh.observation, 0).outcome, Outcome::Matches);
    assert!(!inv.get(id).unwrap().debt);
}

#[test]
fn early_error_status_is_absence_but_cannot_confirm_start() {
    let mut inv = ResourceInventory::default();
    let (id, w) = prepare(&mut inv, instance());
    let mut child =
        ManagedEngine::spawn(&mut inv, id, w, 0, Command::new(BIN).arg("--invalid")).unwrap();
    let status = child.wait_for_exit(LIMIT).unwrap();
    assert_eq!(status.code(), Some(2));
    let sample = child.observe(&inv, w, 0).unwrap();
    assert_eq!(sample.state, ProcessState::Exited(status));
    assert_eq!(sample.identity.start_ticks, None);
    assert_eq!(sample.observation.presence, Presence::Absent);
    assert_eq!(inv.apply(&sample.observation, 0).outcome, Outcome::Missing);
    assert!(!inv.get(id).unwrap().cleanup_confirmed());
}

#[test]
fn a_remaining_group_blocks_stop_even_after_other_groups_detach() {
    let mut inv = ResourceInventory::default();
    let (id, w) = prepare(&mut inv, instance());
    let mut child = ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()).unwrap();
    inv.apply(&child.observe(&inv, w, 0).unwrap().observation, 0);
    let user = |n| {
        ResourceOwner::group(
            w.instance,
            guardian::guard::Binding {
                group: Group::Tree(pid(n)),
                generation: 1,
            },
        )
    };
    for n in 1..=3 {
        inv.attach(id, user(n)).unwrap();
    }
    for n in 1..=2 {
        inv.detach(id, user(n)).unwrap();
    }
    let stop = work(w.instance, Operation::Stop, 2);
    assert_eq!(inv.begin(id, stop, 0), Err(RegistryError::InUse));
    assert_eq!(child.request_exit(&inv, stop, 0), Err(RegistryError::Stale));
    assert_eq!(child.poll(), ProcessState::Running);
    assert_eq!(inv.get(id).unwrap().users().count(), 1);
}

#[test]
fn delayed_exit_for_pending_stop_requires_current_generation_work() {
    let mut inv = ResourceInventory::default();
    let (id, w) = prepare(&mut inv, instance());
    let mut a = ManagedEngine::spawn(&mut inv, id, w, 0, &mut helper()).unwrap();
    inv.apply(&a.observe(&inv, w, 0).unwrap().observation, 0);
    let stop = work(w.instance, Operation::Stop, 2);
    inv.begin(id, stop, 0).unwrap();
    a.request_exit(&inv, stop, 0).unwrap();
    a.wait_for_exit(LIMIT).unwrap();
    let delayed = a.observe(&inv, stop, 0).unwrap();

    let mut next = w.instance;
    next.generation = 2;
    let new_id = inv.next_id().unwrap();
    inv.register(
        new_id,
        ResourceKind::Route(Kind::Engine),
        ResourceOwner::route(next),
    )
    .unwrap();
    let start = work(next, Operation::Start, 3);
    inv.begin(new_id, start, 0).unwrap();
    let mut replacement = ManagedEngine::spawn(&mut inv, new_id, start, 0, &mut helper()).unwrap();
    let before = inv.snapshot();
    assert_eq!(inv.apply(&delayed.observation, 0).outcome, Outcome::Stale);
    assert_eq!(a.observe(&inv, stop, 0), Err(RegistryError::Stale));
    assert_eq!(inv.snapshot(), before);
    let fresh = replacement.observe(&inv, start, 0).unwrap();
    assert_eq!(inv.apply(&fresh.observation, 0).outcome, Outcome::Matches);

    inv.mark_lost(id, stop).unwrap();
    let inspect = work(next, Operation::Inspect, 4);
    inv.begin(id, inspect, 0).unwrap();
    let gone = a.observe(&inv, inspect, 0).unwrap();
    assert_eq!(inv.apply(&gone.observation, 0).outcome, Outcome::Matches);
    inv.retire(id, a.owner()).unwrap();
    assert_eq!(replacement.poll(), ProcessState::Running);
}
