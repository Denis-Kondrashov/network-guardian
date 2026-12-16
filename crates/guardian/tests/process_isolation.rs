use guardian::{adapters::*, domain::*, runtime::*, scenario::*};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
mod common;
use common::{Session, Worker};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[test]
fn b_keeps_its_tcp_session_while_a_recovers() {
    verify(A, CHROME, B, FIREFOX);
}

#[test]
fn a_keeps_its_tcp_session_while_b_recovers() {
    verify(B, FIREFOX, A, CHROME);
}

fn verify(victim: RouteId, lost: ProcessId, survivor: RouteId, kept: ProcessId) {
    let deadline = Instant::now() + Duration::from_secs(12);
    let workers = Rc::new(RefCell::new(BTreeMap::new()));
    let mut engine = LocalEngine {
        inventory: BTreeMap::new(),
        workers: Rc::clone(&workers),
        deadline,
        recovery: None,
    };
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    engine.start_ready(&mut c, victim).unwrap();
    engine.start_ready(&mut c, survivor).unwrap();
    let initial = *c.state(survivor).unwrap();
    let old = c.state(victim).unwrap().instance;
    let broken = Session::connect(&workers.borrow()[&victim], deadline).unwrap();
    // The worker closes its listener after one accept. This stream is never replaced.
    let live = Session::connect(&workers.borrow()[&survivor], deadline).unwrap();
    let original = live.identity();
    broken.exchange(1).unwrap();
    live.exchange(1).unwrap();
    assert_eq!(c.decide(process(lost)), Decision::Via(victim, Path::Tree));

    workers
        .borrow_mut()
        .get_mut(&victim)
        .unwrap()
        .crash(deadline)
        .unwrap();
    broken.expect_closed().unwrap();
    c.fault(old, Fault::Engine).unwrap();
    assert!(matches!(c.decide(process(lost)), Decision::Block(_)));
    assert_eq!(c.decide(process(kept)), Decision::Via(survivor, Path::Tree));
    live.exchange(2).unwrap();

    engine.retry_due(&mut c, victim).unwrap();
    let fresh = c.state(victim).unwrap().instance;
    assert!(fresh.generation > old.generation);
    assert!(matches!(c.decide(process(lost)), Decision::Block(_)));
    live.exchange(3).unwrap();
    let replacement = Session::connect(&workers.borrow()[&victim], deadline).unwrap();
    assert_ne!(replacement.pid, broken.pid);
    replacement.exchange(1).unwrap();
    confirm(&mut c, victim).unwrap();
    assert_eq!(c.decide(process(lost)), Decision::Via(victim, Path::Tree));
    replacement.exchange(2).unwrap();
    live.exchange(4).unwrap();
    assert_eq!(live.identity(), original);
    assert_eq!(*c.state(survivor).unwrap(), initial);
    assert_eq!(initial.resources.starts, 1);
    assert_eq!(initial.recoveries, 0);
    assert_eq!(c.state(victim).unwrap().recoveries, 1);
    assert_eq!(c.state(victim).unwrap().resources.starts, 2);
    let mut pool = workers.borrow_mut();
    let worker = pool.get_mut(&survivor).unwrap();
    assert_eq!(worker.child.id(), live.pid);
    assert!(worker.child.try_wait().unwrap().is_none());
    drop(pool);
    println!("{} PID {} -> {}, generation {} -> {}, old TCP closed | {} PID {}, fd {}, {} -> {}, replies 1,2,3,4, starts {}, recoveries {}",
        victim.0,broken.pid,replacement.pid,old.generation,fresh.generation,
        survivor.0,live.pid,original.0,original.1,original.2,initial.resources.starts,initial.recoveries);
    for id in [survivor, victim] {
        issue(&mut c, Action::Stop(id)).unwrap();
        engine.drain(&mut c, id).unwrap();
    }
    assert!(workers.borrow().is_empty());
    assert!(Instant::now() < deadline);
}

struct RecoveryCheck {
    survivors: Vec<Live>,
    fail_once: Option<RouteId>,
}

struct LocalEngine {
    inventory: BTreeMap<RouteId, Inventory>,
    recovery: Option<Rc<RefCell<RecoveryCheck>>>,
    workers: Rc<RefCell<BTreeMap<RouteId, Worker>>>,
    deadline: Instant,
}

impl LocalEngine {
    fn start_ready(&mut self, c: &mut Coordinator, id: RouteId) -> Result<(), Error> {
        issue(c, Action::Connect(id))?;
        self.drain(c, id)?;
        confirm(c, id)
    }
    fn retry_due(&mut self, c: &mut Coordinator, id: RouteId) -> Result<(), Error> {
        retry_due(c, id)?;
        self.drain(c, id)
    }
    fn drain(&mut self, c: &mut Coordinator, id: RouteId) -> Result<(), Error> {
        while let Some(w) = c.state(id)?.work {
            let mut next = self.inventory.entry(id).or_default().clone();
            let report = next.apply(w, c.now()).and_then(|inv| {
                match w.operation {
                    Operation::Start => self.start(w.instance)?,
                    Operation::Stop => self.stop(w.target.ok_or(Error::Observation)?.instance)?,
                    _ => (),
                }
                self.inventory.insert(id, next);
                Ok(inv)
            });
            c.complete(w, report)?;
        }
        Ok(())
    }

    fn start(&mut self, instance: Instance) -> Result<(), Error> {
        let mut workers = self.workers.borrow_mut();
        if workers.contains_key(&instance.route) {
            return Err(Error::Duplicate);
        }
        let mut worker = Worker::spawn(self.deadline).map_err(|err| {
            eprintln!("worker startup failed: {err}");
            Error::Adapter(Operation::Start)
        })?;
        if let Some(check) = &self.recovery {
            let mut check = check.borrow_mut();
            // This extra continuity check runs after readiness but
            // before the new child has been handed over to the coordinator.
            for survivor in check.survivors.iter() {
                survivor.burst();
            }
            if check.fail_once == Some(instance.route) {
                check.fail_once = None;
                worker.crash(self.deadline).unwrap();
                return Err(Error::Adapter(Operation::Start));
            }
        }
        workers.insert(instance.route, worker);
        Ok(())
    }

    fn stop(&mut self, instance: Instance) -> Result<(), Error> {
        let route = instance.route;
        if self.inventory[&route]
            .owned
            .iter()
            .any(|r| r.kind == Kind::Engine && r.instance != instance)
        {
            return Err(Error::StaleEvent);
        }
        let Some(mut worker) = self.workers.borrow_mut().remove(&route) else {
            return Ok(());
        };
        let err = |_| Error::Adapter(Operation::Stop);
        if worker.child.try_wait().map_err(err)?.is_none() {
            worker.crash(self.deadline).map_err(err)?;
        }
        Ok(())
    }
}

#[test]
fn repeated_a_crashes_preserve_b() {
    cluster(&[A], &[B], 4, None);
}

#[test]
fn repeated_b_crashes_preserve_a() {
    cluster(&[B], &[A], 4, None);
}

#[test]
fn middle_worker_crash_preserves_both_neighbors() {
    cluster(&[B], &[A, C], 1, None);
}

#[test]
fn two_workers_down_before_repair_preserve_the_third() {
    cluster(&[A, B], &[C], 1, None);
}

#[test]
fn failed_replacement_is_reaped_and_neighbors_keep_exchanging() {
    cluster(&[A], &[B, C], 1, Some(A));
}

const BURST: u64 = 16;

struct Live {
    session: Session,
    original: (i32, SocketAddr, SocketAddr),
    state: State,
    count: Cell<u64>,
}

impl Live {
    fn burst(&self) {
        for _ in 0..BURST {
            let next = self.count.get() + 1;
            self.session.exchange(next).unwrap();
            self.count.set(next);
        }
        assert_eq!(self.original, self.session.identity());
    }
}

fn application(route: RouteId) -> (Flow<'static>, Decision) {
    match route {
        A => (process(CHROME), Decision::Via(A, Path::Tree)),
        B => (process(FIREFOX), Decision::Via(B, Path::Tree)),
        C => (request(Owner::Docker), Decision::Via(C, Path::Docker)),
        _ => panic!("unknown fixture route"),
    }
}

fn cluster(victims: &[RouteId], survivors: &[RouteId], rounds: u64, fail: Option<RouteId>) {
    let deadline = Instant::now() + Duration::from_secs(12);
    let workers = Rc::new(RefCell::new(BTreeMap::new()));
    let check = Rc::new(RefCell::new(RecoveryCheck {
        survivors: Vec::new(),
        fail_once: None,
    }));
    let mut engine = LocalEngine {
        inventory: BTreeMap::new(),
        workers: Rc::clone(&workers),
        deadline,
        recovery: Some(Rc::clone(&check)),
    };
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    let mut sessions = BTreeMap::new();
    for &id in victims.iter().chain(survivors) {
        engine.start_ready(&mut c, id).unwrap();
        let session = Session::connect(&workers.borrow()[&id], deadline).unwrap();
        session.exchange(1).unwrap();
        sessions.insert(id, session);
    }
    for id in survivors {
        let session = sessions.remove(id).unwrap();
        check.borrow_mut().survivors.push(Live {
            original: session.identity(),
            session,
            state: *c.state(*id).unwrap(),
            count: Cell::new(1),
        });
    }
    check.borrow_mut().fail_once = fail;
    let mut attempts = 0;
    for _ in 0..rounds {
        for &id in victims {
            let source = c.state(id).unwrap().instance;
            workers
                .borrow_mut()
                .get_mut(&id)
                .unwrap()
                .crash(deadline)
                .unwrap();
            sessions[&id].expect_closed().unwrap();
            c.resource_lost(source, Fault::Engine).unwrap();
            assert!(matches!(c.decide(application(id).0), Decision::Block(_)));
        }
        // All victims are down together. No restart before this exchange.
        for live in &check.borrow().survivors {
            live.burst();
        }
        for &id in victims {
            let before = *c.state(id).unwrap();
            let (flow, expected) = application(id);
            let failing = check.borrow().fail_once == Some(id);
            if failing {
                assert_eq!(
                    engine.retry_due(&mut c, id),
                    Err(Error::Adapter(Operation::Start))
                );
                attempts += 1;
                assert!(!workers.borrow().contains_key(&id));
                assert!(matches!(c.decide(flow), Decision::Block(_)));
                assert_eq!(c.state(id).unwrap().resources, before.resources);
                assert_eq!(c.timer(id).unwrap().due, c.now() + 2);
            }
            engine.retry_due(&mut c, id).unwrap();
            attempts += 1;
            assert!(c.state(id).unwrap().instance.generation > before.instance.generation);
            assert!(matches!(c.decide(flow), Decision::Block(_)));
            let fresh = Session::connect(&workers.borrow()[&id], deadline).unwrap();
            assert_ne!(fresh.pid, sessions[&id].pid);
            fresh.exchange(1).unwrap();
            confirm(&mut c, id).unwrap();
            assert_eq!(c.decide(flow), expected);
            fresh.exchange(2).unwrap();
            sessions.insert(id, fresh);
        }
        for live in &check.borrow().survivors {
            live.burst();
            let id = live.state.instance.route;
            let (flow, expected) = application(id);
            assert_eq!(c.decide(flow), expected);
            assert_eq!(*c.state(id).unwrap(), live.state);
            let mut pool = workers.borrow_mut();
            let child = &mut pool.get_mut(&id).unwrap().child;
            assert_eq!(child.id(), live.session.pid);
            assert!(child.try_wait().unwrap().is_none());
        }
    }
    for &id in victims.iter().chain(survivors) {
        issue(&mut c, Action::Stop(id)).unwrap();
        engine.drain(&mut c, id).unwrap();
    }
    assert!(workers.borrow().is_empty());
    for session in sessions.values() {
        session.expect_closed().unwrap();
    }
    for live in &check.borrow().survivors {
        assert_eq!(live.count.get(), 1 + BURST * (2 * rounds + attempts));
        live.session.expect_closed().unwrap();
        println!(
            "{} PID {}, replies 1..{}, {} restarts, {} recoveries",
            live.state.instance.route.0,
            live.session.pid,
            live.count.get(),
            live.state.resources.starts - 1,
            live.state.recoveries
        );
    }
    assert!(Instant::now() < deadline);
}
