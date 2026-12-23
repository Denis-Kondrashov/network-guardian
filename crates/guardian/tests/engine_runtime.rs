//! Engine-only executor exercises the actual route timers with virtual time.
use guardian::{adapters::Work, domain::*, runtime::*, scenario::*};

fn runtime() -> EngineRuntime {
    EngineRuntime::new(profile()).unwrap()
}
fn lost(c: &mut EngineRuntime, w: Work) -> Timer {
    let stop = c.cleanup(w.instance).unwrap();
    assert_eq!(stop.target, w.target);
    c.retired(stop).unwrap();
    let Recovery::Scheduled(t) = c.state(A).unwrap().recovery else {
        panic!("missing timer")
    };
    t
}

#[test]
fn running_is_not_a_transport_or_guard_report() {
    let mut c = runtime();
    let w = c.start(A, None).unwrap();
    c.running(w, false).unwrap();
    let s = c.state(A).unwrap();
    assert_eq!(s.resources.starts, 1);
    assert_eq!((s.resources.tuns, s.resources.dns), (0, 0));
    assert_eq!(s.protection, Protection::Unknown);
    assert_eq!(s.transport, Transport::Off);
    assert!(s.permit.is_none() && s.valid_until.is_none());
    assert_eq!(c.running(w, true), Err(Error::StaleEvent));
    assert_eq!(c.start(A, None), Err(Error::Busy));
}

#[test]
fn short_lifetimes_retain_capped_route_backoff_until_stable_read() {
    let mut c = runtime();
    let mut w = c.start(A, None).unwrap();
    for delay in [1, 2, 5, 10, 30, 60, 60, 60] {
        c.running(w, true).unwrap(); // spawn cannot claim stability
        let timer = lost(&mut c, w);
        assert_eq!(c.state(A).unwrap().last_fault, Some(Fault::Engine));
        assert_eq!(timer.due - c.now(), delay);
        assert_eq!(c.start(A, Some(timer)), Err(Error::WrongState));
        c.advance(timer.due).unwrap();
        w = c.start(A, Some(timer)).unwrap();
    }
    c.running(w, false).unwrap();
    c.advance(c.now() + 10).unwrap();
    let read = c.inspect(w.instance).unwrap();
    c.running(read, true).unwrap();
    assert_eq!(lost(&mut c, w).due - c.now(), 1);
}

#[test]
fn spawn_failures_and_early_exit_share_the_route_policy() {
    let mut c = runtime();
    let mut w = c.start(A, None).unwrap();
    for delay in [1, 2, 5, 10, 30, 60, 60] {
        c.launch_failed(w, Error::Executor).unwrap();
        assert_eq!(c.launch_failed(w, Error::Executor), Err(Error::StaleEvent));
        let Recovery::Scheduled(timer) = c.state(A).unwrap().recovery else {
            panic!("timer")
        };
        assert_eq!(timer.due - c.now(), delay);
        c.advance(timer.due).unwrap();
        w = c.start(A, Some(timer)).unwrap();
    }
    assert_eq!(lost(&mut c, w).due - c.now(), 60);
}

#[test]
fn stop_and_timeout_fence_late_launch_until_exact_cleanup() {
    for stop in [true, false] {
        let mut c = runtime();
        let w = c.start(A, None).unwrap();
        if stop {
            c.stop(A).unwrap();
            c.stop(A).unwrap();
        } else {
            c.advance(OP_TIMEOUT_SECS).unwrap();
            assert_eq!(c.state(A).unwrap().error, Some(Error::Timeout));
        }
        assert_eq!(c.running(w, false), Err(Error::StaleEvent));
        assert_eq!(c.start(A, None), Err(Error::Busy));
        let cleanup = c.cleanup(w.instance).unwrap();
        c.retired(cleanup).unwrap();
        assert_eq!(c.retired(cleanup), Err(Error::StaleEvent));
        assert_eq!(c.cleanup(w.instance), Err(Error::StaleEvent));
        if stop {
            assert_eq!(c.state(A).unwrap().recovery, Recovery::Idle);
            c.start(A, None).unwrap();
        } else {
            assert!(matches!(
                c.state(A).unwrap().recovery,
                Recovery::Scheduled(_)
            ));
        }
    }
}

#[test]
fn cancelled_timer_and_previous_generation_cannot_replace_current_child() {
    let mut c = runtime();
    let old = c.start(A, None).unwrap();
    c.running(old, false).unwrap();
    let timer = lost(&mut c, old);
    c.stop(A).unwrap();
    c.advance(60).unwrap();
    assert_eq!(c.start(A, Some(timer)), Err(Error::StaleEvent));
    assert_eq!(c.state(A).unwrap().intent, Intent::Stopped);
    let new = c.start(A, None).unwrap();
    c.running(new, false).unwrap();
    let before = *c.state(A).unwrap();
    assert_eq!(c.cleanup(old.instance), Err(Error::StaleEvent));
    assert_eq!(c.inspect(old.instance), Err(Error::StaleEvent));
    assert_eq!(c.retired(old), Err(Error::StaleEvent));
    assert_eq!(*c.state(A).unwrap(), before);
}

#[test]
fn uncertain_read_is_debt_without_a_restart_timer() {
    let mut c = runtime();
    let w = c.start(A, None).unwrap();
    c.uncertain(w).unwrap();
    c.advance(999).unwrap();
    assert!(c.state(A).unwrap().debt);
    assert_eq!(c.start(A, None), Err(Error::Busy));
    let read = c.inspect(w.instance).unwrap();
    c.running(read, false).unwrap();
    assert!(!c.state(A).unwrap().debt);
    assert_eq!(c.state(A).unwrap().resources.starts, 1);
}
