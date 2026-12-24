use guardian::{
    domain::Error,
    runtime::*,
    scenario::{A, B},
};

fn policy(initial: u64, max: u64) -> EnginePolicy {
    EnginePolicy::new(true, true, initial, max, 3).unwrap()
}

#[test]
fn custom_intervals_include_both_edges_and_skip_duplicate_steps() {
    let mut c = EngineRuntime::local().unwrap();
    c.add(A, policy(3, 17)).unwrap();
    let mut timer = None;
    for delay in [3, 5, 10, 17, 17, 17, 17, 17] {
        let work = c.start(A, timer).unwrap();
        c.launch_failed(work, Error::Executor).unwrap();
        let Recovery::Scheduled(t) = c.state(A).unwrap().recovery else {
            panic!("timer")
        };
        assert_eq!(t.due - c.now(), delay);
        c.advance(t.due).unwrap();
        timer = Some(t);
    }
}

#[test]
fn changing_a_deadline_fences_old_timer_and_preserves_neighbor() {
    let mut c = EngineRuntime::local().unwrap();
    for id in [A, B] {
        c.add(id, policy(10, 17)).unwrap();
        let w = c.start(id, None).unwrap();
        c.launch_failed(w, Error::Executor).unwrap();
    }
    c.advance(4).unwrap();
    let Recovery::Scheduled(old) = c.state(A).unwrap().recovery else {
        panic!("timer")
    };
    let b = *c.state(B).unwrap();
    c.configure(A, policy(7, 13)).unwrap();
    let Recovery::Scheduled(new) = c.state(A).unwrap().recovery else {
        panic!("timer")
    };
    assert_eq!(new.due, 7);
    assert_eq!(*c.state(B).unwrap(), b);
    c.advance(10).unwrap();
    assert_eq!(c.start(A, Some(old)), Err(Error::StaleEvent));
    let w = c.start(A, Some(new)).unwrap();
    c.launch_failed(w, Error::Executor).unwrap();
    assert!(matches!(c.state(A).unwrap().recovery,Recovery::Scheduled(t) if t.due==20));
}

#[test]
fn disabled_removed_and_restored_route_cannot_reuse_old_work() {
    let mut c = EngineRuntime::local().unwrap();
    let disabled = EnginePolicy::new(false, true, 1, 60, 10).unwrap();
    c.add(A, disabled).unwrap();
    assert_eq!(c.start(A, None), Err(Error::WrongState));
    c.configure(A, policy(1, 5)).unwrap();
    let w = c.start(A, None).unwrap();
    assert_eq!(c.remove(A), Err(Error::Busy));
    c.stop(A).unwrap();
    assert_eq!(c.remove(A), Err(Error::Busy));
    c.launch_failed(w, Error::Cancelled).unwrap();
    c.remove(A).unwrap();
    assert_eq!(c.state(A), Err(Error::UnknownRoute));
    c.add(A, policy(1, 5)).unwrap();
    let fresh = c.start(A, None).unwrap();
    assert!(fresh.instance.generation > w.instance.generation);
    assert!(fresh.sequence > w.sequence);
    assert_eq!(c.running(w, true), Err(Error::StaleEvent));
}

#[test]
fn stability_requires_elapsed_time_and_a_fresh_read_after_uncertainty() {
    let mut c = EngineRuntime::local().unwrap();
    c.add(A, policy(1, 17)).unwrap();
    let mut w = c.start(A, None).unwrap();
    for (elapsed, expected) in [(0, 1), (2, 2), (3, 1)] {
        c.running(w, false).unwrap();
        let read = c.inspect(w.instance).unwrap();
        c.uncertain(read).unwrap();
        c.advance(c.now() + 500).unwrap();
        let read = c.inspect(w.instance).unwrap();
        c.running(read, true).unwrap();
        c.advance(c.now() + elapsed).unwrap();
        let read = c.inspect(w.instance).unwrap();
        c.running(read, true).unwrap();
        let stop = c.cleanup(w.instance).unwrap();
        c.retired(stop).unwrap();
        let Recovery::Scheduled(timer) = c.state(A).unwrap().recovery else {
            panic!("missing timer")
        };
        assert_eq!(timer.due - c.now(), expected);
        c.advance(timer.due).unwrap();
        w = c.start(A, Some(timer)).unwrap();
    }
}

#[test]
fn turning_off_auto_restart_cancels_pending_and_future_failures() {
    let mut c = EngineRuntime::local().unwrap();
    c.add(A, policy(7, 7)).unwrap();
    let w = c.start(A, None).unwrap();
    c.launch_failed(w, Error::Executor).unwrap();
    let Recovery::Scheduled(timer) = c.state(A).unwrap().recovery else {
        panic!("missing timer")
    };
    c.configure(A, policy(7, 7).with_auto_restart(false))
        .unwrap();
    c.advance(999).unwrap();
    assert!(c.start(A, Some(timer)).is_err());
    let w = c.start(A, None).unwrap();
    c.launch_failed(w, Error::Executor).unwrap();
    assert_eq!(c.state(A).unwrap().recovery, Recovery::Idle);
    assert_eq!(c.state(A).unwrap().intent, Intent::Stopped);
}
