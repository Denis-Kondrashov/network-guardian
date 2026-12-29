use guardian::{
    domain::{Error, Group, Instance, Protection, RouteId},
    runtime::{Fault, Intent, Recovery, Transport},
    scenario::{pid, profile, A, B, C},
};
use guardian_linux::{
    EngineCommand::*, EngineEvent, EngineEventKind as Event, EnginePhase, EngineSupervisor,
    EVENT_CAPACITY,
};
use std::{
    path::Path,
    process::Command,
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_ng-linux");
const LIMIT: Duration = Duration::from_secs(6);

fn helper(fail: bool) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.arg(if fail { "__engine-fail" } else { "__engine" });
    cmd
}

fn setup(factory: impl Fn(Instance) -> Command + Send + Sync + 'static) -> EngineSupervisor {
    let group = |n| Group::Tree(pid(n));
    EngineSupervisor::new(
        profile(),
        vec![
            (A, vec![group(1), group(2), group(3)]),
            (B, vec![group(4), group(5)]),
            (C, vec![group(6)]),
        ],
        factory,
    )
    .unwrap()
}

fn wait(s: &EngineSupervisor, id: RouteId, kind: Event) -> EngineEvent {
    let end = Instant::now() + LIMIT;
    loop {
        let next = s
            .next_event(end.saturating_duration_since(Instant::now()))
            .unwrap()
            .unwrap_or_else(|| panic!("missing {kind:?} for {id:?}: {:?}", s.snapshot(id)));
        if next.kind == kind && next.status.route == id {
            return next;
        }
        assert!(Instant::now() < end);
    }
}

fn gone(pid: u32) {
    assert!(!Path::new(&format!("/proc/{pid}")).try_exists().unwrap());
}

#[test]
fn simultaneous_a_and_b_recover_once_with_original_groups_while_c_accepts_commands() {
    let mut s = setup(|i| first_generation_fault(i, &[A, B]));
    s.command(C, Start).unwrap();
    wait(&s, C, Event::Running);
    let c = s.snapshot(C).unwrap();
    for id in [B, A] {
        s.command(id, Start).unwrap();
    }
    let end = Instant::now() + LIMIT;
    let mut seen = Vec::new();
    let mut replacements = Vec::new();
    let mut running = Vec::new();
    while replacements.len() < 2 {
        let event = s
            .next_event(end.saturating_duration_since(Instant::now()))
            .unwrap()
            .unwrap();
        let row = event.status;
        match event.kind {
            Event::Running if row.instance.generation == 1 => running.push(row),
            Event::RestartScheduled => {
                assert!(row.delay.unwrap() <= Duration::from_secs(1));
                assert!(!seen.contains(&row.route));
                seen.push(row.route);
                let state = s.snapshot(row.route).unwrap();
                assert!(state.users.is_empty());
                assert_eq!(state.runtime.last_fault, Some(Fault::Engine));
                assert_eq!(state.runtime.protection, Protection::Unknown);
                assert_eq!(s.command(row.route, Start), Err(Error::Busy));
                let current = s.command(C, Inspect).unwrap();
                assert_eq!(current.users, c.users);
                assert_eq!(current.status.pid, c.status.pid);
                assert_eq!(current.status.instance, c.status.instance);
                assert_eq!(current.status.resource, c.status.resource);
            }
            Event::Restarted => {
                assert!(!replacements.contains(&row.route));
                replacements.push(row.route);
                let old = running.iter().find(|v| v.route == row.route).unwrap();
                gone(old.pid.unwrap());
                assert_ne!(old.resource, row.resource);
                assert_eq!(row.instance.generation, 2);
                assert_eq!(row.stats.recoveries, 1);
                assert_eq!(row.stats.starts, 2);
                assert_eq!(row.stats.crashes, 1);
                let snapshot = s.snapshot(row.route).unwrap();
                assert_eq!(snapshot.runtime.recoveries, 1);
                assert_eq!(snapshot.runtime.transport, Transport::Off);
                let expected = if row.route == A { 1..=3 } else { 4..=5 };
                assert_eq!(
                    snapshot.users.iter().map(|u| u.group).collect::<Vec<_>>(),
                    expected.map(|n| Group::Tree(pid(n))).collect::<Vec<_>>()
                );
                assert!(snapshot.users.iter().all(|u| u.generation == 2));
            }
            _ => (),
        }
    }
    assert_eq!(seen.len(), 2);
    let pids = [A, B, C].map(|id| s.snapshot(id).unwrap().status.pid.unwrap());
    s.shutdown().unwrap();
    for pid in pids {
        gone(pid);
    }
}

fn first_generation_fault(i: Instance, victims: &[RouteId]) -> Command {
    helper(i.generation == 1 && victims.contains(&i.route))
}

#[test]
fn c_can_be_the_only_victim_and_a_and_b_keep_their_actual_users() {
    let s = setup(|i| first_generation_fault(i, &[C]));
    for id in [A, B, C] {
        s.command(id, Start).unwrap();
        wait(&s, id, Event::Running);
    }
    let old = [A, B, C].map(|id| s.snapshot(id).unwrap());
    let new = wait(&s, C, Event::Restarted);
    assert_eq!(new.status.groups, 1);
    assert_ne!(new.status.resource, old[2].status.resource);
    for prior in &old[..2] {
        let current = s.command(prior.status.route, Inspect).unwrap();
        assert_eq!(prior.status.pid, current.status.pid);
        assert_eq!(prior.status.instance, current.status.instance);
        assert_eq!(prior.status.resource, current.status.resource);
        assert_eq!(prior.users, current.users);
    }
}

#[test]
fn stop_and_disabling_recovery_both_cancel_pending_timers() {
    let s = setup(|_| helper(true));
    for id in [A, B] {
        s.command(id, Start).unwrap();
    }
    for _ in 0..2 {
        let deadline = Instant::now() + LIMIT;
        loop {
            let event = s
                .next_event(deadline.saturating_duration_since(Instant::now()))
                .unwrap()
                .unwrap();
            if event.kind == Event::RestartScheduled {
                let id = event.status.route;
                s.command(id, if id == A { Stop } else { AutoRestart(false) })
                    .unwrap();
                break;
            }
        }
    }
    s.command(A, Stop).unwrap();
    thread::sleep(Duration::from_millis(1100));
    for id in [A, B] {
        let snap = s.snapshot(id).unwrap();
        assert_eq!(snap.status.phase, EnginePhase::Stopped);
        assert_eq!(snap.status.stats.starts, 1);
        assert_eq!(snap.runtime.intent, Intent::Stopped);
        assert_eq!(snap.runtime.recovery, Recovery::Idle);
    }
}

#[test]
fn cancellation_during_launch_leaves_neighbor_responsive() {
    let (entered, notice) = mpsc::sync_channel(1);
    let (release, gate) = mpsc::sync_channel(1);
    let gate = Arc::new(Mutex::new(gate));
    let s = setup(move |i| {
        if i.route == A {
            entered.send(()).unwrap();
            gate.lock().unwrap().recv_timeout(LIMIT).unwrap();
        }
        helper(false)
    });
    s.command(A, Start).unwrap();
    notice.recv_timeout(LIMIT).unwrap();
    assert_eq!(
        s.command(A, Stop).unwrap().status.phase,
        EnginePhase::Stopping
    );
    assert_eq!(s.command(A, Start), Err(Error::Busy));
    s.command(B, Start).unwrap();
    wait(&s, B, Event::Running);
    release.send(()).unwrap();
    let row = wait(&s, A, Event::Stopped).status;
    assert_eq!(row.stats.starts, 0);
    assert_eq!(row.stats.crashes, 0);
    assert!(row.resource.is_none());
    assert_eq!(s.snapshot(B).unwrap().status.stats.starts, 1);
}

#[test]
fn manual_restart_supersedes_exit_and_repeated_stop_is_idempotent() {
    let s = setup(|i| first_generation_fault(i, &[A]));
    s.command(A, Start).unwrap();
    let first = wait(&s, A, Event::Running).status;
    s.command(A, Restart).unwrap();
    let new = wait(&s, A, Event::Running).status;
    gone(first.pid.unwrap());
    assert_eq!(new.stats.starts, 2);
    assert_eq!(new.stats.recoveries, 0);
    assert_ne!(new.resource, first.resource);
    assert!(new.instance.generation > first.instance.generation);
    s.command(A, Stop).unwrap();
    s.command(A, Stop).unwrap();
    wait(&s, A, Event::Stopped);
    assert_eq!(s.snapshot(A).unwrap().status.stats.exits, 2);
    gone(new.pid.unwrap());
}

#[test]
fn failed_spawn_and_executor_panic_do_not_stall_other_routes() {
    let s = setup(|i| match i.route {
        A => Command::new("/proc/self/exe/nonexistent"),
        B => panic!("synthetic executor failure"),
        _ => helper(false),
    });
    for (id, expected) in [
        (A, Error::Adapter(guardian::domain::Operation::Start)),
        (B, Error::Executor),
    ] {
        s.command(id, Start).unwrap();
        let failure = wait(&s, id, Event::RestartFailed);
        assert_eq!(
            failure.status.stats.last_error,
            Some(guardian_linux::EngineError::Operation(expected))
        );
        assert_eq!(failure.status.stats.failures, 1);
        assert_eq!(failure.status.stats.starts, 0);
        assert!(failure.status.resource.is_none());
        s.command(id, Stop).unwrap();
    }
    s.command(C, Start).unwrap();
    wait(&s, C, Event::Running);
}

#[test]
fn failed_automatic_launch_keeps_delay_and_does_not_leak_registration() {
    let mut s = setup(|i| {
        if i.generation == 1 {
            helper(true)
        } else {
            Command::new("/proc/self/exe/missing")
        }
    });
    s.command(A, Start).unwrap();
    let first = wait(&s, A, Event::RestartScheduled);
    let failed = wait(&s, A, Event::RestartFailed);
    assert!(failed.at - first.at >= Duration::from_millis(990));
    let next = wait(&s, A, Event::RestartScheduled).status;
    assert_eq!(next.stats.failures, 1);
    assert!(next.delay.unwrap() > Duration::from_millis(1900));
    assert_eq!(next.stats.recoveries, 0);
    s.shutdown().unwrap();
}

#[test]
fn repeated_short_real_launches_do_not_reset_the_backoff() {
    let s = setup(|_| helper(true));
    s.command(A, Start).unwrap();
    wait(&s, A, Event::RestartScheduled);
    let next = wait(&s, A, Event::RestartScheduled).status;
    assert_eq!(next.stats.crashes, 2);
    assert_eq!(next.stats.starts, 2);
    assert!(next.delay.unwrap() > Duration::from_millis(1900));
    s.command(A, Stop).unwrap();
    wait(&s, A, Event::RestartCancelled);
}

#[test]
fn bounded_event_queue_and_no_background_process_on_drop() {
    let s = setup(|_| helper(false));
    s.command(A, Start).unwrap();
    let pid = wait(&s, A, Event::Running).status.pid.unwrap();
    for _ in 0..EVENT_CAPACITY + 10 {
        s.command(A, Inspect).unwrap();
    }
    let mut count = 0;
    while s.next_event(Duration::ZERO).unwrap().is_some() {
        count += 1;
    }
    assert_eq!(count, EVENT_CAPACITY);
    drop(s);
    gone(pid);
}

#[test]
fn assignments_are_unique_and_not_limited_to_three_routes() {
    let mut p = profile();
    let mut extra = p.routes[0].clone();
    extra.id = RouteId('D');
    p.routes.push(extra);
    let group = Group::Tree(pid(42));
    assert!(matches!(
        EngineSupervisor::new(p.clone(), vec![(A, vec![group]), (B, vec![group])], |_| {
            helper(false)
        }),
        Err(Error::Duplicate)
    ));
    let s = EngineSupervisor::new(
        p,
        [A, B, C, RouteId('D')].map(|id| (id, vec![])).into(),
        |_| helper(false),
    )
    .unwrap();
    s.command(RouteId('D'), Start).unwrap();
    wait(&s, RouteId('D'), Event::Running);
}

#[test]
fn repeated_shutdown_cannot_turn_an_unfinished_launch_into_success() {
    let (entered, notice) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let gate = Mutex::new(wait);
    let mut s = setup(move |_| {
        entered.send(()).unwrap();
        gate.lock().unwrap().recv_timeout(LIMIT * 2).unwrap();
        helper(false)
    });
    s.command(A, Start).unwrap();
    notice.recv_timeout(LIMIT).unwrap();
    let first = s.shutdown();
    let repeated = s.shutdown();
    release.send(()).unwrap();
    // Cancellation is checked after the factory returns, before spawning.
    assert_eq!(
        notice.recv_timeout(LIMIT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    assert_eq!(first, Err(Error::Timeout));
    assert_eq!(repeated, first);
}
