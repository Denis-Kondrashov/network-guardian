//! The parent owns the TCP client, worker and authoritative B inventory.
//! A fixed-size loopback protocol carries only synthetic events for this fixture.
use super::*;
use crate::adapters::{Kind, Lease, Resource};
use crate::scenario::*;
use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::fd::AsRawFd,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};
#[path = "../bin/ng-sim/worker.rs"]
mod worker;

const LIMIT: Duration = Duration::from_secs(3);
const TEST: &str = "runtime::restart_tests::two_controller_processes_reconcile_a_surviving_worker";
const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const D: RouteId = RouteId('D');
struct Owned(Child);
impl Owned {
    fn reap(&mut self) -> std::io::Result<std::process::ExitStatus> {
        let end = Instant::now() + LIMIT;
        while self.0.try_wait()?.is_none() {
            if Instant::now() >= end {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            thread::park_timeout(Duration::from_millis(1));
        }
        self.0.wait()
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
        }
        let _ = self.reap();
    }
}
fn bounded(s: TcpStream) -> TcpStream {
    s.set_read_timeout(Some(LIMIT)).unwrap();
    s.set_write_timeout(Some(LIMIT)).unwrap();
    s.set_nodelay(true).unwrap();
    s
}
fn spawn(role: &str) -> (Owned, TcpStream) {
    let listener = TcpListener::bind((HOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut child = Owned(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env(
                "NG_TEST_PORT",
                listener.local_addr().unwrap().port().to_string(),
            )
            .env("NG_TEST_ROLE", role)
            .spawn()
            .unwrap(),
    );
    let end = Instant::now() + LIMIT;
    loop {
        match listener.accept() {
            Ok((s, _)) => return (child, bounded(s)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(child.0.try_wait().unwrap().is_none() && Instant::now() < end);
                thread::park_timeout(Duration::from_millis(1));
            }
            Err(e) => panic!("{e}"),
        }
    }
}

fn send(s: &mut TcpStream, data: &[u128]) {
    for n in data {
        s.write_all(&n.to_be_bytes()).unwrap();
    }
}
fn recv<const N: usize>(s: &mut TcpStream) -> [u128; N] {
    std::array::from_fn(|_| {
        let mut b = [0; 16];
        s.read_exact(&mut b).unwrap();
        u128::from_be_bytes(b)
    })
}
fn instance(session: u128, route: RouteId, generation: u128) -> Instance {
    Instance {
        session,
        route,
        generation: generation.try_into().unwrap(),
    }
}
fn kind(n: u128) -> Kind {
    [Kind::Engine, Kind::Tun, Kind::Dns][n as usize]
}
const OPS: [Operation; 9] = [
    Operation::Inspect,
    Operation::Guard,
    Operation::CreateTun,
    Operation::CreateDns,
    Operation::Start,
    Operation::Verify,
    Operation::Stop,
    Operation::Release,
    Operation::CloseDirect,
];
fn work_frame(w: Work) -> [u128; 9] {
    assert!(w.binding.is_none(), "transport-only test protocol");
    let target = w.target.unwrap_or(Resource {
        instance: w.instance,
        kind: Kind::Engine,
    });
    [
        w.instance.session,
        w.instance.generation.into(),
        OPS.iter().position(|op| *op == w.operation).unwrap() as u128,
        w.sequence.into(),
        w.revision,
        w.deadline,
        target.instance.session,
        target.instance.generation.into(),
        target.kind as u128,
    ]
}
fn work_from(frame: [u128; 9], route: RouteId) -> Work {
    let [session, generation, op, seq, revision, deadline, owner, g, k] = frame;
    let operation = OPS[op as usize];
    let target = matches!(
        operation,
        Operation::Start
            | Operation::Stop
            | Operation::Release
            | Operation::CreateTun
            | Operation::CreateDns
    )
    .then(|| Resource {
        instance: instance(owner, route, g),
        kind: kind(k),
    });
    Work {
        binding: None,
        instance: instance(session, route, generation),
        operation,
        target,
        lease: None,
        sequence: seq.try_into().unwrap(),
        revision,
        deadline,
    }
}
fn report(s: &mut TcpStream, inv: &Inventory) {
    send(
        s,
        &[
            inv.guarded.into(),
            inv.flows as u128,
            inv.owned.len() as u128,
            inv.flow_until.unwrap_or(0).into(),
        ],
    );
    for r in &inv.owned {
        send(
            s,
            &[
                r.instance.session,
                r.instance.generation.into(),
                r.kind as u128,
            ],
        );
    }
}
fn read_report(s: &mut TcpStream, w: Work) -> Inventory {
    let [guard, flows, n, until] = recv(s);
    assert!(n <= 5);
    let mut inv = Inventory {
        guarded: guard == 1,
        flows: flows.try_into().unwrap(),
        flow_until: (until != 0).then(|| until.try_into().unwrap()),
        owner: Some((w.instance.session, w.instance.route)),
        serial: w.sequence,
        ..Inventory::default()
    };
    for _ in 0..n {
        let [owner, g, k] = recv(s);
        inv.owned.insert(Resource {
            instance: instance(owner, w.instance.route, g),
            kind: kind(k),
        });
    }
    inv
}

fn exchange(tcp: &mut TcpStream, pid: u32, n: u64) {
    tcp.write_all(&n.to_be_bytes()).unwrap();
    let mut actual = [0; 16];
    tcp.read_exact(&mut actual).unwrap();
    assert_eq!(actual[..4], pid.to_be_bytes());
    assert_eq!(actual[4..6], tcp.local_addr().unwrap().port().to_be_bytes());
    assert_eq!(actual[6..8], tcp.peer_addr().unwrap().port().to_be_bytes());
    assert_eq!(actual[8..], n.to_be_bytes());
}

const GRANT: Group = Group::Tree(CHROME);
const UNTIL: u64 = 2;
const EVENTS: usize = 19;
fn controller(s: &mut TcpStream, first: bool) {
    let mut p = profile();
    p.routes.push(RouteSpec {
        id: D,
        hops: vec![ServerId(1)],
    });
    p.apps.retain(|(app, _)| *app != App::Ide);
    p.apps.push((App::Ide, D));
    let mut c = Coordinator::deferred(p).unwrap();
    register_apps(&mut c).unwrap();
    let old = if first { [0; EVENTS] } else { recv(s) };
    let version = c.version();
    let grant = Action::AllowDirect(A, GRANT, UNTIL);
    if !first {
        assert_ne!(old[0], version.session);
        let stale = Version {
            session: old[0],
            revision: old[1],
        };
        assert_eq!(c.command(1, stale, grant.clone()), Err(Error::StaleVersion));
        assert_eq!(c.last_command(), 0);
    }
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    let mut a = Inventory::default();
    let mut events = [0; EVENTS];
    events[0] = version.session;
    events[1] = version.revision;
    if first {
        c.command(1, version, grant).unwrap();
        while let Some(w) = c.state(A).unwrap().work {
            c.complete(w, a.apply(w, 0)).unwrap();
        }
        let lease = c.state(A).unwrap().permit.unwrap();
        events[2] = lease.instance.generation.into();
        events[3] = lease.until.into();
        assert_eq!(
            c.decide(process(CHROME)),
            Decision::Direct(Direct::Temporary)
        );
    } else {
        let prior = Lease {
            instance: instance(old[0], A, old[2]),
            group: GRANT,
            until: old[3] as u64,
        };
        assert_eq!(a.open(prior, 0), Err(Error::InvalidGrant));
        c.command(1, version, Action::Stop(A)).unwrap();
        while let Some(w) = c.state(A).unwrap().work {
            c.complete(w, a.apply(w, 0)).unwrap();
        }
        assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    }

    if first {
        issue(&mut c, Action::Connect(B)).unwrap();
    } else {
        c.recover(B).unwrap();
    }
    while let Some(w) = c.state(B).unwrap().work {
        assert!(matches!(c.decide(process(FIREFOX)), Decision::Block(_)));
        send(s, &work_frame(w));
        c.complete(w, Ok(read_report(s, w))).unwrap();
    }
    send(s, &[0; 9]);
    let token = c.begin_probe(B).unwrap();
    events[4..7].copy_from_slice(&[
        token.instance.generation.into(),
        token.sequence.into(),
        token.expires.into(),
    ]);
    if !first {
        assert_eq!(events[4..7], old[4..7]);
        let stale = Token {
            instance: instance(old[0], B, old[4]),
            sequence: old[5] as u64,
            expires: old[6] as u64,
        };
        assert_eq!(c.finish_probe(stale, healthy(B)), Err(Error::StaleEvent));
        assert!(matches!(c.decide(process(FIREFOX)), Decision::Block(_)));
    }
    c.finish_probe(token, healthy(B)).unwrap();
    assert_eq!(c.decide(process(FIREFOX)), Decision::Via(B, Path::Tree));

    // Identical command numbers and revisions for C in both controllers.
    c.command(3, c.version(), Action::Connect(C)).unwrap();
    let mut local = Inventory::default();
    while let Some(w) = c.state(C).unwrap().work {
        let response = local.apply(w, 0);
        if w.operation == Operation::Start {
            events[7..16].copy_from_slice(&work_frame(w));
            if !first {
                let prior = work_from(old[7..16].try_into().unwrap(), C);
                assert_eq!(
                    (prior.sequence, prior.revision, prior.instance.generation),
                    (w.sequence, w.revision, w.instance.generation)
                );
                assert_eq!(
                    c.complete(prior, Ok(read_report(s, prior))),
                    Err(Error::StaleEvent)
                );
                assert_eq!(c.state(C).unwrap().work, Some(w));
            } else {
                report(s, response.as_ref().unwrap());
            }
        }
        c.complete(w, response).unwrap();
    }
    confirm(&mut c, C).unwrap();
    c.fault(c.state(C).unwrap().instance, Fault::Path).unwrap();
    let timer = c.timer(C).unwrap();
    events[16..19].copy_from_slice(&[
        timer.instance.generation.into(),
        timer.sequence.into(),
        timer.due.into(),
    ]);
    c.advance(timer.due).unwrap();
    if !first {
        assert_eq!(events[16..19], old[16..19]);
        let prior = Timer {
            instance: instance(old[0], C, old[16]),
            sequence: old[17] as u64,
            due: old[18] as u64,
        };
        assert_eq!(c.retry(prior), Err(Error::StaleEvent));
    }
    c.retry(timer).unwrap();
    while let Some(w) = c.state(C).unwrap().work {
        c.complete(w, local.apply(w, c.now())).unwrap();
    }
    confirm(&mut c, C).unwrap();
    if first {
        send(s, &events);
        issue(&mut c, Action::Stop(B)).unwrap();
        let inspect = c.state(B).unwrap().work.unwrap();
        send(s, &work_frame(inspect));
        c.complete(inspect, Ok(read_report(s, inspect))).unwrap();
        send(s, &work_frame(c.state(B).unwrap().work.unwrap()));
        // A separate group has a real failed close before controller death.
        let mut d = Inventory::default();
        issue(&mut c, Action::AllowDirect(D, Group::Tree(IDE), 10)).unwrap();
        while let Some(w) = c.state(D).unwrap().work {
            c.complete(w, d.apply(w, c.now())).unwrap();
        }
        d.open(c.state(D).unwrap().permit.unwrap(), c.now())
            .unwrap();
        issue(&mut c, Action::Stop(D)).unwrap();
        loop {
            let w = c.state(D).unwrap().work.unwrap();
            if w.operation == Operation::CloseDirect {
                assert_eq!(c.complete(w, Err(Error::Executor)), Err(Error::Executor));
                assert!(c.state(D).unwrap().debt && d.lease.is_none());
                send(s, &work_frame(w));
                report(s, &d);
                break;
            }
            c.complete(w, d.apply(w, c.now())).unwrap();
        }
        // Parent terminates us with an unacknowledged operation in flight.
        let _ = recv::<1>(s);
    } else {
        assert_eq!(c.decide(process(FIREFOX)), Decision::Via(B, Path::Tree));
        assert!(matches!(c.decide(process(IDE_GIT)), Decision::Block(_)));
        issue(&mut c, Action::Stop(D)).unwrap();
        while let Some(w) = c.state(D).unwrap().work {
            send(s, &work_frame(w));
            c.complete(w, Ok(read_report(s, w))).unwrap();
        }
        assert_eq!(c.state(D).unwrap().resources.direct_closures, 1);
        for route in [A, B, C, D] {
            assert!(c.state(route).unwrap().work.is_none());
        }
        send(s, &[1]);
    }
}

#[test]
fn two_controller_processes_reconcile_a_surviving_worker() {
    if let Ok(port) = std::env::var("NG_TEST_PORT") {
        let mut s = bounded(
            TcpStream::connect_timeout(
                &SocketAddr::from((HOST, port.parse::<u16>().unwrap())),
                LIMIT,
            )
            .unwrap(),
        );
        let role = std::env::var("NG_TEST_ROLE").unwrap();
        if role == "worker" {
            worker::run(s).unwrap();
        } else {
            controller(&mut s, role == "first");
        }
        return;
    }
    let (mut worker, mut ready) = spawn("worker");
    let mut frame = [0; 6];
    ready.read_exact(&mut frame).unwrap();
    assert_eq!(&frame[..4], b"NG01");
    let addr = SocketAddr::from((HOST, u16::from_be_bytes([frame[4], frame[5]])));
    let mut tcp = bounded(TcpStream::connect_timeout(&addr, LIMIT).unwrap());
    let identity = |s: &TcpStream| {
        (
            s.as_raw_fd(),
            s.local_addr().unwrap(),
            s.peer_addr().unwrap(),
        )
    };
    let original = identity(&tcp);
    let pid = worker.0.id();
    let mut b = Inventory::default();
    let (mut first, mut wire) = spawn("first");
    loop {
        let frame = recv(&mut wire);
        if frame[0] == 0 {
            break;
        }
        let w = work_from(frame, B);
        if w.operation == Operation::Start {
            exchange(&mut tcp, pid, 1);
        }
        report(&mut wire, &b.apply(w, 0).unwrap());
    }
    let mut creation = Vec::new();
    let header = recv::<4>(&mut wire);
    creation.extend(header);
    for _ in 0..header[2] {
        creation.extend(recv::<3>(&mut wire));
    }
    let old = recv::<EVENTS>(&mut wire);
    let inspect = work_from(recv(&mut wire), B);
    report(&mut wire, &b.apply(inspect, 0).unwrap());
    let stale_stop = work_from(recv(&mut wire), B);
    assert_eq!(stale_stop.operation, Operation::Stop);
    let failed = work_from(recv(&mut wire), D);
    let mut debt = read_report(&mut wire, failed);
    assert_eq!(debt.flows, 1);
    assert_eq!(debt.flow_until, Some(10));
    let grant = Lease {
        instance: instance(old[0], A, old[2]),
        group: GRANT,
        until: old[3] as u64,
    };
    let mut direct = Inventory {
        guarded: true,
        lease: Some(grant),
        ..Inventory::default()
    };
    let start = Instant::now();
    direct.open(grant, 0).unwrap();
    first.0.kill().unwrap();
    assert!(!first.reap().unwrap().success());
    exchange(&mut tcp, pid, 2);
    assert_eq!(direct.flows, 1);
    // Independent clock in the supervisor. No calls to the crashed controller.
    while start.elapsed().as_secs() < grant.until {
        thread::park_timeout(Duration::from_millis(2));
    }
    direct.expire(start.elapsed().as_secs());
    assert_eq!(direct.flows, 0);
    assert_eq!(
        direct.open(grant, start.elapsed().as_secs()),
        Err(Error::InvalidGrant)
    );
    exchange(&mut tcp, pid, 3);
    let (mut second, mut wire) = spawn("second");
    assert_ne!(first.0.id(), second.0.id());
    send(&mut wire, &old);
    let mut seen = Vec::new();
    let foreign = Resource {
        instance: instance(0, B, 99),
        kind: Kind::Dns,
    };
    loop {
        let frame = recv(&mut wire);
        if frame[0] == 0 {
            break;
        }
        let w = work_from(frame, B);
        if seen.is_empty() {
            assert_eq!(w.operation, Operation::Inspect);
            assert!(worker.0.try_wait().unwrap().is_none());
            b.owned.retain(|r| r.kind != Kind::Dns);
            let survivors: Vec<_> = b.owned.iter().copied().collect();
            b.owned.insert(Resource {
                instance: instance(old[0], B, 77),
                kind: Kind::Tun,
            });
            b.foreign.insert(foreign);
            b.unknown = true;
            assert_eq!(
                b.takeover(inspect.instance, w.instance, &survivors),
                Err(Error::UnknownOwner)
            );
            b.unknown = false;
            b.takeover(inspect.instance, w.instance, &survivors)
                .unwrap();
            assert_eq!(b.apply(stale_stop, 1).unwrap_err(), Error::StaleEvent);
            exchange(&mut tcp, pid, 4);
        }
        seen.push(w.operation);
        report(&mut wire, &b.apply(w, 0).unwrap());
    }
    assert_eq!(
        seen,
        [
            Operation::Inspect,
            Operation::Release,
            Operation::CreateDns,
            Operation::Verify
        ]
    );
    assert!(b.foreign.contains(&foreign));
    assert_eq!((b.owned.len(), b.flows), (3, 0));
    send(&mut wire, &creation);
    for expected in [Operation::Inspect, Operation::CloseDirect] {
        let w = work_from(recv(&mut wire), D);
        assert_eq!(w.operation, expected);
        if expected == Operation::Inspect {
            debt.takeover(failed.instance, w.instance, &[]).unwrap();
        }
        report(&mut wire, &debt.apply(w, 1).unwrap());
    }
    assert_eq!(debt.flows, 0);
    assert_eq!(recv::<1>(&mut wire), [1]);
    assert!(second.reap().unwrap().success());
    exchange(&mut tcp, pid, 5);
    assert_eq!(original, identity(&tcp));
    println!(
        "controllers {} -> {}, surviving B {pid} {original:?} replies 1..5",
        first.0.id(),
        second.0.id()
    );
    worker.0.kill().unwrap();
    assert!(!worker.reap().unwrap().success());
}
