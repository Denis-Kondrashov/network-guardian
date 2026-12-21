mod common;
use common::{Session, Worker};
use guardian::{adapters::*, domain::*, runtime::*, scenario::*};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(3);

struct Gate {
    op: Operation,
    entered: mpsc::SyncSender<Work>,
    release: mpsc::Receiver<()>,
    held: Arc<AtomicBool>,
}

struct Handle {
    entered: mpsc::Receiver<Work>,
    release: mpsc::SyncSender<()>,
    held: Arc<AtomicBool>,
}

impl Handle {
    fn entered(&self) -> Work {
        let w = self.entered.recv_timeout(LIMIT).unwrap();
        self.assert_held();
        w
    }
    fn assert_held(&self) {
        assert!(self.held.load(Ordering::Acquire));
    }
    fn resume(&self) {
        self.release.try_send(()).unwrap();
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        let _ = self.release.try_send(());
    }
}

#[derive(Default)]
struct World {
    inv: Inventory,
    worker: Option<(Instance, Worker)>,
    log: Vec<Work>,
    gate: Option<Gate>,
    fail_close: bool,
}

#[derive(Clone, Default)]
struct Lab(Arc<Mutex<World>>);
impl Lab {
    fn hold(&self, op: Operation) -> Handle {
        let (entered, rx) = mpsc::sync_channel(1);
        let (tx, release) = mpsc::sync_channel(1);
        let held = Arc::new(AtomicBool::new(false));
        self.0.lock().unwrap().gate = Some(Gate {
            op,
            entered,
            release,
            held: held.clone(),
        });
        Handle {
            entered: rx,
            release: tx,
            held,
        }
    }

    fn session(&self, deadline: Instant) -> Session {
        let mut world = self.0.lock().unwrap();
        let (_, w) = world.worker.as_mut().unwrap();
        assert!(w.child.try_wait().unwrap().is_none());
        Session::connect(w, deadline).unwrap()
    }

    fn flows(&self) -> usize {
        self.0.lock().unwrap().inv.flows
    }
    fn open(&self, lease: Lease, now: u64) {
        self.0.lock().unwrap().inv.open(lease, now).unwrap();
    }
}

struct Local {
    lab: Lab,
    deadline: Instant,
    processes: bool,
}
impl Adapter for Local {
    fn execute(&mut self, w: Work, ctx: &Context<'_>) -> Result<Inventory, Error> {
        let mut world = self.lab.0.lock().unwrap();
        world.log.push(w);
        if ctx.cancelled() {
            return Err(Error::Cancelled);
        }
        if w.operation == Operation::CloseDirect && std::mem::take(&mut world.fail_close) {
            return Err(Error::Adapter(Operation::CloseDirect));
        }
        let mut shadow = world.inv.clone();
        let report = shadow.apply(w, ctx.now())?;
        if self.processes {
            match w.operation {
                Operation::Start => {
                    assert!(world.worker.is_none());
                    let worker = Worker::spawn(self.deadline)
                        .map_err(|_| Error::Adapter(Operation::Start))?;
                    world.worker = Some((w.instance, worker));
                }
                Operation::Stop => {
                    if let Some((instance, worker)) = world.worker.as_mut() {
                        if *instance != w.target.unwrap().instance {
                            return Err(Error::StaleEvent);
                        }
                        worker
                            .crash(self.deadline)
                            .map_err(|_| Error::Adapter(Operation::Stop))?;
                        world.worker = None;
                    }
                }
                _ => (),
            }
        }
        world.inv = shadow;
        // Hold the response after the physical effect. No control lock is held.
        if world.gate.as_ref().is_some_and(|g| g.op == w.operation) {
            let gate = world.gate.take().unwrap();
            drop(world);
            gate.held.store(true, Ordering::Release);
            gate.entered.try_send(w).unwrap();
            let resumed = gate.release.recv_timeout(LIMIT);
            gate.held.store(false, Ordering::Release);
            resumed.map_err(|_| Error::Timeout)?;
        }
        Ok(report)
    }
}

struct Rig {
    service: Service,
    labs: BTreeMap<RouteId, Lab>,
    clock: Arc<AtomicU64>,
    deadline: Instant,
    command: u64,
}
fn wait(mut condition: impl FnMut() -> bool) {
    let end = Instant::now() + LIMIT;
    while !condition() {
        assert!(Instant::now() < end, "watchdog expired");
        thread::park_timeout(Duration::from_millis(1));
    }
}
fn group(id: RouteId) -> (Group, Flow<'static>, Decision) {
    match id {
        A => (
            Group::Tree(CHROME),
            process(CHROME),
            Decision::Via(A, Path::Tree),
        ),
        B => (
            Group::Tree(FIREFOX),
            process(FIREFOX),
            Decision::Via(B, Path::Tree),
        ),
        C => (
            Group::Docker,
            request(Owner::Docker),
            Decision::Via(C, Path::Docker),
        ),
        _ => unreachable!(),
    }
}
impl Rig {
    fn new(real: bool, processes: bool) -> Self {
        let deadline = Instant::now() + Duration::from_secs(11);
        let clock = Arc::new(AtomicU64::new(0));
        let source = if real {
            Clock::Live(Instant::now())
        } else {
            Clock::Manual(clock.clone())
        };
        let mut labs = BTreeMap::new();
        let mut c = Coordinator::deferred(profile()).unwrap();
        register_apps(&mut c).unwrap();
        let service = Service::start(c, source, |id| {
            let lab = Lab::default();
            labs.insert(id, lab.clone());
            Box::new(Local {
                lab,
                deadline,
                processes,
            })
        })
        .unwrap();
        assert_eq!(service.executors(), 3);
        Self {
            service,
            labs,
            clock,
            deadline,
            command: 0,
        }
    }
    fn issue(&mut self, action: Action) -> Result<(), Error> {
        self.command += 1;
        self.service
            .command(self.command, self.service.version().unwrap(), action)
    }
    fn state(&self, id: RouteId) -> State {
        self.service.state(id).unwrap()
    }
    fn settle(&self, id: RouteId) {
        wait(|| self.state(id).work.is_none());
        assert_eq!(self.state(id).error, None);
    }
    fn tick(&self, t: u64) {
        self.clock.store(t, Ordering::Release);
    }
    fn decision(&self, id: RouteId) -> Decision {
        self.service.decide(group(id).1).unwrap()
    }
    fn blocked(&self, id: RouteId) {
        assert!(matches!(self.decision(id), Decision::Block(_)));
    }
    fn confirm(&self, id: RouteId) {
        self.settle(id);
        let t = self.service.begin_probe(id).unwrap();
        self.service.finish_probe(t, healthy(id)).unwrap();
        assert_eq!(self.decision(id), group(id).2);
    }
    fn ready(&mut self, id: RouteId) {
        self.issue(Action::Connect(id)).unwrap();
        self.confirm(id);
    }
    fn grant(&mut self, id: RouteId, until: u64) {
        self.issue(Action::AllowDirect(id, group(id).0, until))
            .unwrap();
        self.settle(id);
        assert_eq!(self.decision(id), Decision::Direct(Direct::Temporary));
        self.labs[&id].open(self.state(id).permit.unwrap(), 0);
        assert_eq!(self.labs[&id].flows(), 1);
    }
    fn close(mut self) {
        for id in [A, B, C] {
            self.service.revoke(id).unwrap();
            self.settle(id);
            let world = self.labs[&id].0.lock().unwrap();
            assert!(world.worker.is_none());
            assert_eq!(world.inv.flows, 0);
        }
        self.service.shutdown(LIMIT).unwrap();
        assert_eq!(self.service.executors(), 0);
        assert!(Instant::now() < self.deadline);
    }
}

#[test]
fn three_routes_stay_responsive_under_a_real_stall() {
    for (a, b, fail) in [(A, B, false), (B, A, true)] {
        let mut r = Rig::new(false, true);
        r.ready(C);
        let c = r.state(C);
        let stream = r.labs[&C].session(r.deadline);
        let original = stream.identity();
        stream.exchange(1).unwrap();
        r.ready(b);
        r.grant(b, 4);
        r.labs[&b].0.lock().unwrap().fail_close = fail;
        let gate = r.labs[&a].hold(Operation::Start);
        r.issue(Action::Connect(a)).unwrap();
        let late = gate.entered();
        let old = r.labs[&a].session(r.deadline);
        old.exchange(1).unwrap();
        r.blocked(a);
        r.tick(3);
        assert_eq!(r.decision(b), Decision::Direct(Direct::Temporary));
        stream.exchange(2).unwrap();
        r.tick(4);
        r.blocked(b);
        wait(|| r.state(b).work.is_none());
        if fail {
            assert_eq!(
                r.state(b).error,
                Some(Error::Adapter(Operation::CloseDirect))
            );
            assert!(r.state(b).debt);
            assert_eq!(r.labs[&b].flows(), 1);
            assert_eq!(
                r.issue(Action::AllowDirect(b, group(b).0, 9)),
                Err(Error::WrongState)
            );
            r.blocked(b);
        }
        r.issue(Action::Stop(b)).unwrap();
        r.settle(b);
        assert_eq!(r.labs[&b].flows(), 0);
        assert_eq!(r.state(b).resources.direct_closures, 1);
        assert_eq!(
            r.labs[&b]
                .0
                .lock()
                .unwrap()
                .log
                .iter()
                .filter(|w| w.operation == Operation::CloseDirect)
                .count(),
            1 + usize::from(fail)
        );
        r.confirm(C);
        stream.exchange(3).unwrap();
        gate.assert_held();
        r.tick(5);
        assert_eq!(r.state(a).error, Some(Error::Timeout));
        r.tick(6);
        let replacement = r.state(a).work.unwrap();
        assert_eq!(replacement.operation, Operation::Inspect);
        assert_ne!(replacement.instance, late.instance);
        gate.assert_held();
        println!("{} held, {} direct t=3, blocked t=4, close retry={fail}, C PID {} {:?} replies 1..3, t=6 new inspect before release",a.0,b.0,stream.pid,original);
        gate.resume();
        r.confirm(a);
        old.expect_closed().unwrap();
        let fresh = r.labs[&a].session(r.deadline);
        assert_ne!(fresh.pid, old.pid);
        fresh.exchange(1).unwrap();
        {
            let world = r.labs[&a].0.lock().unwrap();
            assert!(world
                .log
                .iter()
                .any(|w| w.operation == Operation::Stop && w.target == late.target));
            assert!(!world.inv.owned.contains(&late.target.unwrap()));
            assert_eq!(world.worker.as_ref().unwrap().0, replacement.instance);
        }
        r.blocked(b);
        r.ready(b);
        stream.exchange(4).unwrap();
        assert_eq!(original, stream.identity());
        assert_eq!(r.state(C).instance, c.instance);
        assert_eq!(r.state(C).resources, c.resources);
        assert_eq!(r.state(C).recoveries, 0);
        assert_eq!(
            r.labs[&C]
                .0
                .lock()
                .unwrap()
                .worker
                .as_ref()
                .unwrap()
                .1
                .child
                .id(),
            stream.pid
        );
        r.close();
        stream.expect_closed().unwrap();
        fresh.expect_closed().unwrap();
    }
}

#[test]
fn real_time_revocation_runs_without_commands_or_decisions() {
    let mut r = Rig::new(true, true);
    r.ready(C);
    let stream = r.labs[&C].session(r.deadline);
    stream.exchange(1).unwrap();
    r.grant(B, 1);
    let gate = r.labs[&A].hold(Operation::Start);
    r.issue(Action::Connect(A)).unwrap();
    gate.entered();
    wait(|| r.labs[&B].flows() == 0);
    gate.assert_held();
    r.blocked(B);
    stream.exchange(2).unwrap();
    gate.resume();
    r.confirm(A);
    r.close();
}

#[test]
fn held_repair_keeps_tunnel_tcp_then_stop_cancels_a_probe() {
    let mut r = Rig::new(false, true);
    r.ready(A);
    r.ready(B);
    let stream = r.labs[&B].session(r.deadline);
    let id = stream.identity();
    stream.exchange(1).unwrap();
    let gate = r.labs[&A].hold(Operation::Start);
    r.service.fault(r.state(A).instance, Fault::Engine).unwrap();
    r.tick(1);
    gate.entered();
    stream.exchange(2).unwrap();
    r.confirm(B);
    assert_eq!(id, stream.identity());
    let probe = r.service.begin_probe(B).unwrap();
    r.issue(Action::Stop(B)).unwrap();
    r.blocked(B);
    assert_eq!(
        r.service.finish_probe(probe, healthy(B)),
        Err(Error::StaleEvent)
    );
    r.settle(B);
    stream.expect_closed().unwrap();
    gate.assert_held();
    gate.resume();
    r.confirm(A);
    r.ready(B);
    r.close();
}

#[test]
fn independent_progress_for_each_held_operation_and_overload() {
    for op in [
        Operation::Inspect,
        Operation::Guard,
        Operation::Start,
        Operation::CreateTun,
        Operation::CreateDns,
        Operation::Verify,
        Operation::Stop,
        Operation::Release,
        Operation::CloseDirect,
    ] {
        let mut r = Rig::new(false, false);
        r.ready(B);
        if matches!(op, Operation::Stop | Operation::Release) {
            r.ready(A);
        }
        if op == Operation::CloseDirect {
            r.grant(A, 9);
        }
        let gate = r.labs[&A].hold(op);
        match op {
            Operation::Release => {
                r.service.fault(r.state(A).instance, Fault::Tun).unwrap();
                r.tick(1);
            }
            Operation::Stop | Operation::CloseDirect => r.issue(Action::Stop(A)).unwrap(),
            _ => r.issue(Action::Connect(A)).unwrap(),
        }
        let old = gate.entered();
        r.blocked(A);
        for _ in 0..256 {
            assert_eq!(r.issue(Action::Connect(A)), Err(Error::Busy));
        }
        assert_eq!(r.state(A).work, Some(old));
        r.confirm(B);
        r.grant(C, 3);
        r.tick(3);
        r.blocked(C);
        r.settle(C);
        r.service.revoke(A).unwrap();
        r.blocked(A);
        gate.assert_held();
        assert_eq!(r.service.executors(), 3);
        gate.resume();
        r.settle(A);
        r.ready(A);
        r.confirm(B);
        r.close();
    }
}

#[test]
fn two_stalls_and_negative_control_distinguish_revocation_from_cleanup() {
    let mut r = Rig::new(false, false);
    r.grant(B, 2);
    let a = r.labs[&A].hold(Operation::Start);
    let b = r.labs[&B].hold(Operation::Inspect);
    r.issue(Action::Connect(A)).unwrap();
    a.entered();
    r.tick(2);
    b.entered();
    r.blocked(B);
    // Negative control: the independent observer must still see the old flow.
    assert_eq!(r.labs[&B].flows(), 1);
    r.ready(C);
    r.grant(C, 4);
    r.tick(4);
    r.blocked(C);
    r.settle(C);
    assert_eq!(r.labs[&C].flows(), 0);
    a.assert_held();
    b.assert_held();
    b.resume();
    r.settle(B);
    assert_eq!(r.labs[&B].flows(), 0);
    a.resume();
    r.confirm(A);
    r.ready(B);
    r.close();
}

#[test]
fn stopped_service_never_serves_an_old_snapshot() {
    let mut r = Rig::new(false, false);
    r.ready(A);
    r.service.shutdown(LIMIT).unwrap();
    assert!(r.service.decide(process(CHROME)).is_err());
}

#[test]
fn panic_and_disconnected_adapter_are_observable_and_recoverable() {
    struct Broken {
        first: bool,
        panic: bool,
        inv: Inventory,
    }
    impl Adapter for Broken {
        fn execute(&mut self, w: Work, ctx: &Context<'_>) -> Result<Inventory, Error> {
            let report = self.inv.apply(w, ctx.now())?;
            if w.operation == Operation::Start && std::mem::take(&mut self.first) {
                assert!(!self.panic, "controlled executor fault");
                let (tx, rx) = mpsc::sync_channel::<Inventory>(1);
                drop(tx);
                return rx.recv_timeout(LIMIT).map_err(|_| Error::Executor);
            }
            Ok(report)
        }
    }
    for panic in [true, false] {
        let mut c = Coordinator::deferred(profile()).unwrap();
        register_apps(&mut c).unwrap();
        let clock = Arc::new(AtomicU64::new(0));
        let mut service = Service::start(c, Clock::Manual(clock.clone()), |id| {
            Box::new(Broken {
                first: id == A,
                panic,
                inv: Inventory::default(),
            })
        })
        .unwrap();
        for id in [A, B] {
            service
                .command(1, service.version().unwrap(), Action::Connect(id))
                .unwrap();
        }
        wait(|| service.state(A).unwrap().error == Some(Error::Executor));
        assert!(matches!(
            service.decide(process(CHROME)).unwrap(),
            Decision::Block(_)
        ));
        for id in [B, A] {
            if id == A {
                clock.store(1, Ordering::Release);
            }
            wait(|| service.state(id).unwrap().recovery == Recovery::Rechecking);
            service
                .finish_probe(service.begin_probe(id).unwrap(), healthy(id))
                .unwrap();
            assert_eq!(service.decide(group(id).1).unwrap(), group(id).2);
        }
        service.shutdown(LIMIT).unwrap();
    }
}

#[test]
fn cooperative_cancel_reaps_noncooperative_child_by_handle() {
    struct Isolated {
        inv: Inventory,
        entered: mpsc::SyncSender<u32>,
        exited: mpsc::SyncSender<u32>,
        stall: bool,
    }
    impl Adapter for Isolated {
        fn execute(&mut self, w: Work, ctx: &Context<'_>) -> Result<Inventory, Error> {
            if w.operation == Operation::Start && std::mem::take(&mut self.stall) {
                let deadline = Instant::now() + LIMIT;
                // Worker is waiting in accept and has no cancellation protocol.
                let mut child = Worker::spawn(deadline).unwrap();
                let pid = child.child.id();
                self.entered.try_send(pid).unwrap();
                while !ctx.cancelled() {
                    assert!(Instant::now() < deadline);
                    thread::park_timeout(Duration::from_millis(1));
                }
                child.crash(deadline).unwrap();
                assert!(child.child.try_wait().unwrap().is_some());
                self.exited.try_send(pid).unwrap();
                return Err(Error::Cancelled);
            }
            self.inv.apply(w, ctx.now())
        }
    }
    let (entered, start) = mpsc::sync_channel(1);
    let (exited, end) = mpsc::sync_channel(1);
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    let mut service = Service::start(c, Clock::Live(Instant::now()), |id| {
        Box::new(Isolated {
            inv: Inventory::default(),
            entered: entered.clone(),
            exited: exited.clone(),
            stall: id == A,
        })
    })
    .unwrap();
    service
        .command(1, service.version().unwrap(), Action::Connect(A))
        .unwrap();
    let child = start.recv_timeout(LIMIT).unwrap();
    service
        .command(2, service.version().unwrap(), Action::Connect(B))
        .unwrap();
    wait(|| service.state(B).unwrap().work.is_none());
    service
        .finish_probe(service.begin_probe(B).unwrap(), healthy(B))
        .unwrap();
    assert_eq!(service.decide(process(FIREFOX)), Ok(group(B).2));
    service.revoke(A).unwrap();
    assert_eq!(end.recv_timeout(LIMIT).unwrap(), child);
    wait(|| service.state(A).unwrap().work.is_none());
    service
        .command(3, service.version().unwrap(), Action::Connect(A))
        .unwrap();
    wait(|| service.state(A).unwrap().work.is_none());
    service
        .finish_probe(service.begin_probe(A).unwrap(), healthy(A))
        .unwrap();
    assert_eq!(service.decide(process(CHROME)), Ok(group(A).2));
    service.shutdown(LIMIT).unwrap();
}

#[test]
fn early_worker_exit_and_missing_executable_fail_readiness() {
    let end = Instant::now() + LIMIT;
    let bin = env!("CARGO_BIN_EXE_ng-sim");
    assert_eq!(
        Worker::launch(end, bin, "invalid-test-mode")
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        Worker::launch(end, &format!("{bin}/missing"), "__worker")
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::NotADirectory
    );
    assert!(Instant::now() < end);
}

#[test]
fn a_live_profile_swap_does_not_stall_expiration_or_consume_neighbor_evidence() {
    let mut r = Rig::new(false, false);
    r.ready(B);
    let token = r.service.begin_probe(B).unwrap();
    let gate = r.labs[&A].hold(Operation::Start);
    r.issue(Action::Connect(A)).unwrap();
    gate.entered();
    let mut p = profile();
    p.apps.push((App::Other, A));
    r.issue(Action::Replace(p)).unwrap();
    r.service.finish_probe(token, healthy(B)).unwrap();
    assert_eq!(r.decision(B), group(B).2);
    assert_eq!(r.state(A).error, Some(Error::Cancelled));
    r.grant(C, 2);
    r.tick(2);
    r.blocked(C);
    r.settle(C);
    gate.assert_held();
    gate.resume();
    r.confirm(A);
    r.close();
}

#[test]
fn service_cannot_reuse_evidence_from_detached_adapters() {
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    for (id, action) in [
        (A, Action::Connect(A)),
        (B, Action::AllowDirect(B, Group::Tree(FIREFOX), 30)),
        (C, Action::Connect(C)),
    ] {
        let mut detached = Inventory::default();
        issue(&mut c, action).unwrap();
        while let Some(w) = c.state(id).unwrap().work {
            c.complete(w, detached.apply(w, 0)).unwrap();
        }
    }
    confirm(&mut c, A).unwrap();
    c.fault(c.state(C).unwrap().instance, Fault::Path).unwrap();
    let due = c.timer(C).unwrap().due;
    c.advance(due).unwrap();
    let token = c.begin_probe(A).unwrap();
    let version = c.version();
    assert_eq!(c.decide(process(CHROME)), group(A).2);
    assert_eq!(
        c.decide(process(FIREFOX)),
        Decision::Direct(Direct::Temporary)
    );
    let mut service = Service::start(c, Clock::Manual(Arc::new(AtomicU64::new(due))), |_| {
        Box::new(Inventory::default())
    })
    .unwrap();
    for id in [A, B, C] {
        assert!(matches!(
            service.decide(group(id).1),
            Ok(Decision::Block(_))
        ));
        wait(|| service.state(id).unwrap().work.is_none());
    }
    assert_eq!(
        service.finish_probe(token, healthy(A)),
        Err(Error::StaleEvent)
    );
    assert_eq!(
        service.command(4, version, Action::AllowDirect(B, group(B).0, 40)),
        Err(Error::StaleVersion)
    );
    assert_eq!(service.state(B).unwrap().intent, Intent::Stopped);
    assert_eq!(service.state(C).unwrap().recoveries, 1);
    service
        .finish_probe(service.begin_probe(C).unwrap(), healthy(C))
        .unwrap();
    assert_eq!(service.decide(group(C).1), Ok(group(C).2));
    service
        .finish_probe(service.begin_probe(A).unwrap(), healthy(A))
        .unwrap();
    assert_eq!(service.decide(process(CHROME)), Ok(group(A).2));
    service.shutdown(LIMIT).unwrap();
}
