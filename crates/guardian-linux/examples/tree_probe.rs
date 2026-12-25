//! Fixture and measurement driver for the existing restricted observation boot.
#[path = "tree_probe/applications.rs"]
mod applications;
#[path = "../src/bin/ng-linux/management.rs"]
mod management;

use guardian::{
    domain::*,
    runtime::{Clock, Coordinator, Service},
    scenario::{process, profile, A, B},
};
use guardian_linux::{
    guard_backend::{DisposableGuest, GuardReports, LinuxGuard},
    process_group::{helper, GroupError, GroupSnapshot, ManagedProcessGroup, Result},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    thread,
    time::{Duration, Instant},
};

fn send(row: Value) -> Result<()> {
    println!("{row}");
    io::stdout().flush()?;
    let mut ack = [0; 2];
    io::stdin().read_exact(&mut ack)?;
    if ack != *b"+\n" {
        return Err(GroupError::Cancelled);
    }
    Ok(())
}

fn root(s: &GroupSnapshot) -> ProcessId {
    let Group::Tree(id) = s.binding.group else {
        unreachable!()
    };
    id
}

fn identity(id: ProcessId) -> [u64; 3] {
    [id.pid.into(), id.launch, id.generation]
}

fn record(s: &GroupSnapshot, reports: &GuardReports) -> Value {
    snapshot_record(s, reports.latest(s.binding.group))
}

fn snapshot_record(
    s: &GroupSnapshot,
    report: Option<guardian_linux::guard_backend::Report>,
) -> Value {
    let members = s.members.as_ref().map(|list| {
        list.iter()
            .map(|(id, exe)| json!([identity(*id), exe]))
            .collect::<Vec<_>>()
    });
    let evidence = report.as_ref().and_then(|r| r.status).map(|g| {
        let e = g.evidence.effects;
        json!({"state": format!("{:?}",g.evidence.state), "debt":g.debt,
            "effects":[e.new_connections_blocked,e.old_path_blocked,e.transport_closed,e.resource_destroyed]})
    });
    json!({"group":identity(root(s)), "route":s.instance.route.0,
        "generation":s.instance.generation, "binding":s.binding.generation,
        "phase":format!("{:?}",s.phase), "root_exit":s.root_exit.map(|e| e.success()),
        "descendants":s.descendants(), "members":members, "net":s.network, "cg":s.cgroup,
        "cleanup":s.cleanup_requested,"debt":s.guard_debt, "started":s.started,
        "work":s.work.map(|w|w.sequence), "guard":evidence,
        "name":report.and_then(|r|r.observed.namespace)})
}

fn ticks() -> Result<u64> {
    let stat = fs::read_to_string("/proc/self/stat")?;
    let mut fields = stat
        .rsplit_once(')')
        .ok_or(GroupError::Unknown)?
        .1
        .split_whitespace()
        .skip(11);
    let mut next = || {
        fields
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(GroupError::Unknown)
    };
    Ok(next()? + next()?)
}

fn exercise(
    guest: &DisposableGuest,
    svc: &Service,
    reports: &BTreeMap<RouteId, GuardReports>,
) -> Result<()> {
    let prepare = |route, app, generation| {
        ManagedProcessGroup::prepare(
            guest.clone(),
            svc,
            reports[&route].clone(),
            route,
            app,
            generation,
        )
    };
    let app = App::Custom(10);
    let start = Instant::now();
    let mut group = prepare(A, app, 7)?;
    let prep = start.elapsed().as_micros();
    let root_id = root(group.status());
    let start = Instant::now();
    group.arm()?;
    let arm = start.elapsed().as_micros();
    let start = Instant::now();
    group.launch(group.status().work.ok_or(GroupError::Unknown)?)?;
    let launch = start.elapsed().as_micros();
    let start = Instant::now();
    group.observe()?;
    let membership = start.elapsed().as_micros();

    let mut same = prepare(A, app, 8)?;
    let mut other = prepare(B, App::Custom(11), 9)?;
    for control in [&mut same, &mut other] {
        control.arm()?;
        control.launch(control.status().work.ok_or(GroupError::Unknown)?)?;
    }
    let a = &reports[&A];
    let b = &reports[&B];
    let mut emit = |case: char, s: &GroupSnapshot, extra: Value| -> Result<()> {
        send(json!({"case":case, "main":record(s,a),
            "controls":[record(&same.observe()?,a),record(&other.observe()?,b)],"extra":extra}))
    };
    emit(
        'A',
        &group.observe()?,
        json!({"prepare_us":prep,"arm_us":arm,"launch_us":launch,
         "membership_us":membership,"executors":svc.executors()}),
    )?;
    let child = group.spawn_descendant(root_id)?;
    emit('B', &group.observe()?, Value::Null)?;
    group.exec_descendant(child)?;
    emit('C', &group.observe()?, Value::Null)?;
    let nested = group.spawn_descendant(child)?;
    let idle = Instant::now();
    let before = ticks()?;
    thread::sleep(Duration::from_secs(1));
    let idle_ticks = ticks()? - before;
    let idle_us = idle.elapsed().as_micros();
    emit(
        'D',
        &group.observe()?,
        json!({"idle_ticks":idle_ticks,"idle_us":idle_us}),
    )?;
    let start = Instant::now();
    let remaining = group.stop_member(root_id)?;
    emit(
        'E',
        &remaining,
        json!({"root_exit_us":start.elapsed().as_micros()}),
    )?;
    emit('F', &group.observe()?, Value::Null)?;
    if group.cleanup() != Err(GroupError::Busy) {
        return Err(GroupError::Cleanup);
    }
    emit('G', group.status(), json!({"busy":true}))?;
    group.stop_member(child)?;
    let start = Instant::now();
    let empty = group.stop_member(nested)?;
    let elapsed = start.elapsed().as_micros();
    let before = record(&empty, a);
    send(json!({"check":"empty","snapshot":before}))?;
    emit(
        'H',
        &group.cleanup()?,
        json!({"empty":before, "last_exit_us":elapsed}),
    )?;
    let controls = [record(&same.shutdown()?, a), record(&other.shutdown()?, b)];

    // Synthetic inputs only, through the very same Service. No OS PID pressure.
    let old = ProcessId {
        pid: u32::MAX,
        launch: 40,
        generation: 1,
    };
    let new = ProcessId {
        launch: 41,
        generation: 2,
        ..old
    };
    svc.register(old, app, Origin::Controlled)?;
    let first = svc.tree_assignment(old)? == (Group::Tree(old), A);
    svc.exit(old)?;
    svc.register(new, App::Custom(11), Origin::Controlled)?;
    let rejected = first
        && svc.exit(old) == Err(Error::InvalidProcess)
        && svc.decide(process(old))? == Decision::Block(Block::UnknownOwner)
        && svc.tree_assignment(old) == Err(Error::UnknownOwner)
        && svc.tree_assignment(new)? == (Group::Tree(new), B);
    svc.exit(new)?;
    send(
        json!({"case":"I","model":[identity(old),identity(new)],"routes":[A.0,B.0],"rejected":rejected,
        "controls":controls}),
    )?;

    let checkpoint = |check: &str, g: &ManagedProcessGroup| {
        send(json!({"check":check,"snapshot":record(g.status(),a)}))
    };
    let mut refused = prepare(A, App::Custom(99), 11)?;
    checkpoint("unbound", &refused)?;
    if refused.arm() != Err(GroupError::Runtime(Error::UnknownOwner))
        || svc.decide(process(root(refused.status())))? != Decision::Block(Block::UnknownOwner)
    {
        return Err(GroupError::Protocol);
    }
    let mut failures = vec![];
    let mut finish = |name: &str, g: &mut ManagedProcessGroup| -> Result<()> {
        let before = record(g.status(), a);
        failures.push(json!({"test":name,"before":before,"after":record(&g.shutdown()?,a)}));
        Ok(())
    };
    finish("unbound", &mut refused)?;
    let mut cancelled = prepare(A, app, 12)?;
    cancelled.arm()?;
    checkpoint("cancelled", &cancelled)?;
    let stale = cancelled.status().work.ok_or(GroupError::Unknown)?;
    finish("cancelled", &mut cancelled)?;
    if cancelled.launch(stale) != Err(GroupError::WrongPhase) {
        return Err(GroupError::Protocol);
    }
    let mut early = prepare(A, app, 13)?;
    checkpoint("early", &early)?;
    if early.arm() != Err(GroupError::EarlyExit) || early.observe()?.root_exit.is_none() {
        return Err(GroupError::Protocol);
    }
    finish("early", &mut early)?;
    let mut fresh = prepare(A, app, 14)?;
    fresh.arm()?;
    checkpoint("stale", &fresh)?;
    if fresh.launch(stale) != Err(GroupError::Stale) {
        return Err(GroupError::Protocol);
    }
    finish("stale", &mut fresh)?;
    send(json!({"case":"J","failures":failures}))
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    match args.as_slice() {
        [_, mode] if mode == "__engine" => {
            if io::stdin().read(&mut [0])? == 0 {
                Ok(())
            } else {
                Err(GroupError::Protocol)
            }
        }
        [_, mode, id, run] if mode == "applications" || mode == "paths" => {
            let guest = DisposableGuest::verify(id, run)?;
            send(json!({"manager":std::process::id()}))?;
            applications::run(guest, mode == "paths").map_err(|e| {
                eprintln!("applications: {e:?}");
                GroupError::Protocol
            })
        }
        [_, mode, depth] if mode == "member" => {
            helper::member(depth.parse().map_err(|_| GroupError::Protocol)?, false)
        }
        [_, mode, id, run] if mode == "gate" => helper::gate(DisposableGuest::verify(id, run)?),
        [_, mode, id, run] if mode == "trial" => {
            let guest = DisposableGuest::verify(id, run)?;
            send(json!({"manager":std::process::id()}))?;
            let mut spec = profile();
            spec.routes.retain(|r| [A, B].contains(&r.id));
            spec.docker = B;
            spec.apps = vec![(App::Custom(10), A), (App::Custom(11), B)];
            let core = Coordinator::deferred(spec)?;
            let mut reports = BTreeMap::new();
            let mut service = Service::start(core, Clock::Live(Instant::now()), |route| {
                let adapter = LinuxGuard::new(route, guest.clone());
                reports.insert(route, adapter.reports());
                Box::new(adapter)
            })?;
            let result = exercise(&guest, &service, &reports);
            service.shutdown(Duration::from_secs(4))?;
            result
        }
        _ => Err(GroupError::Protocol),
    }
}
