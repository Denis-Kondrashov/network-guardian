//! Thin driver for the existing disposable KVM lab. No arbitrary commands.
use guardian::{
    domain::*,
    guard::Binding,
    policy::Profile,
    runtime::{Clock, Coordinator, Service},
};
use guardian_linux::guard_backend::{DisposableGuest, LinuxGuard};
use serde_json::json;
use std::{
    io::{self, BufRead, Read, Write},
    thread,
    time::{Duration, Instant},
};

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    let [_, id, run, mode] = args.as_slice() else {
        return Err("missing scope".into());
    };
    let guest = DisposableGuest::verify(id, run).map_err(|e| format!("{e:?}"))?;
    let route = RouteId('A');
    let root = ProcessId {
        pid: 41,
        launch: 7,
        generation: 2,
    };
    let binding = Binding {
        group: Group::Tree(root),
        generation: 9,
    };
    let app = App::Custom(1);
    let mut core = Coordinator::deferred(Profile {
        servers: vec![Server {
            id: ServerId(1),
            exit: [192, 0, 2, 99].into(),
        }],
        routes: vec![RouteSpec {
            id: route,
            hops: vec![ServerId(1)],
        }],
        apps: vec![(app, route)],
        docker: route,
        sites: vec![],
    })
    .map_err(|e| format!("{e:?}"))?;
    core.register(root, app, Origin::Controlled)
        .map_err(|e| format!("{e:?}"))?;
    let adapter = match mode.as_str() {
        "create" => LinuxGuard::new(route, guest),
        "resume" => LinuxGuard::resume(route, guest, binding),
        _ => return Err("bad mode".into()),
    };
    let reports = adapter.reports();
    let mut only = Some(adapter);
    let mut service = Service::start(core, Clock::Live(Instant::now()), |_| {
        Box::new(only.take().expect("single route fixture"))
    })
    .map_err(|e| format!("{e:?}"))?;
    let mut input = io::stdin().lock();
    loop {
        let mut line = String::new();
        if input
            .by_ref()
            .take(32)
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            break;
        }
        let operation = match line.as_str() {
            "guard\n" if mode == "create" => Operation::Guard,
            "inspect\n" => Operation::Inspect,
            "release\n" if mode == "resume" => Operation::Revoke,
            _ => return Err("bad operation".into()),
        };
        let start = Instant::now();
        service
            .request_guard(route, binding, operation)
            .map_err(|e| format!("{e:?}"))?;
        let report = loop {
            let status = service
                .guard(route, binding.group)
                .map_err(|e| format!("{e:?}"))?;
            if let Some(report) = reports.latest(binding.group).filter(|r| {
                r.status == status && r.status.is_some() && r.work.operation == operation
            }) {
                break report;
            }
            if start.elapsed() > Duration::from_secs(5) {
                return Err("missing completion".into());
            }
            thread::sleep(Duration::from_millis(1));
        };
        let s = report.status.ok_or("lost result")?;
        let o = &report.observed;
        let effects = s.evidence.effects;
        println!(
            "{}",
            json!({
                "operation":format!("{operation:?}"), "sequence":report.work.sequence,"id":report.id.get(),
                "namespace":o.namespace,"identity":o.identity,"owner":o.verified_owner,"resumed":o.resumed,
                "policy":o.policy,"named":o.named,"loopback":o.loopback_only,"tcp":o.tcp_drops,"udp":o.udp_drops,
                "failure":report.failure.map(|e|format!("{e:?}")), "state":format!("{:?}",s.evidence.state),
                "effects":[effects.new_connections_blocked,effects.old_path_blocked,effects.transport_closed,effects.resource_destroyed],
                "core_debt":s.debt,"debt":report.debt,"plan":format!("{:?}",report.outcome),
                "pid":std::process::id(),"us":start.elapsed().as_micros() as u64,
            })
        );
        io::stdout().flush().map_err(|e| e.to_string())?;
    }
    service
        .shutdown(Duration::from_secs(5))
        .map_err(|e| format!("{e:?}"))
}
