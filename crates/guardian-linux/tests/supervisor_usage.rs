//! One test in an isolated process. Resource counters are measurements,
//! not machine-specific acceptance thresholds.
use guardian::{
    domain::RouteId,
    scenario::{profile, A, B, C},
};
use guardian_linux::{EngineCommand, EngineEventKind, EngineSupervisor};
use std::{
    fs,
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

fn wait(s: &EngineSupervisor, id: RouteId) -> u32 {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let e = s
            .next_event(end.saturating_duration_since(Instant::now()))
            .unwrap()
            .unwrap();
        if e.status.route == id && e.kind == EngineEventKind::Running {
            return e.status.pid.unwrap();
        }
        assert!(Instant::now() < end);
    }
}

fn report(label: &str) {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let fields: Vec<_> = status
        .lines()
        .filter(|s| s.starts_with("VmHWM:") || s.starts_with("VmRSS:") || s.starts_with("Threads:"))
        .collect();
    eprintln!("{label}: {fields:?}, descriptors {}", fds());
}
fn fds() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}

fn cpu_ns() -> Option<u64> {
    fs::read_dir("/proc/self/task")
        .ok()?
        .map(|item| {
            let stat = fs::read_to_string(item.ok()?.path().join("schedstat")).ok()?;
            stat.split_whitespace().next()?.parse::<u64>().ok()
        })
        .sum()
}

#[test]
fn idle_and_repeated_replacements_in_one_dispatcher() {
    report("before");
    let before = fds();
    let threads = || fs::read_dir("/proc/self/task").unwrap().count();
    let baseline = threads();
    let mut s = EngineSupervisor::new(profile(), [A, B, C].map(|id| (id, vec![])).into(), |_| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ng-linux"));
        cmd.arg("__engine");
        cmd
    })
    .unwrap();
    let mut pids = Vec::new();
    for id in [A, B, C] {
        s.command(id, EngineCommand::Start).unwrap();
        pids.push(wait(&s, id));
    }
    thread::sleep(Duration::from_millis(30));
    report("active");
    let t = Instant::now();
    let start = cpu_ns();
    thread::sleep(Duration::from_millis(1600));
    let delta = cpu_ns()
        .zip(start)
        .and_then(|(end, start)| end.checked_sub(start));
    eprintln!("idle wall {:?}, parent CPU ns {delta:?}", t.elapsed());
    for i in 1..=6 {
        s.command(A, EngineCommand::Restart).unwrap();
        pids.push(wait(&s, A));
        thread::sleep(Duration::from_millis(10));
        report(&format!("cycle {i}"));
    }
    assert_eq!(s.snapshot(B).unwrap().status.pid, Some(pids[1]));
    assert_eq!(s.snapshot(C).unwrap().status.pid, Some(pids[2]));
    s.shutdown().unwrap();
    for pid in pids {
        assert!(!Path::new(&format!("/proc/{pid}")).try_exists().unwrap());
    }
    // Linux may still be removing a joined task from procfs.
    let limit = Instant::now() + Duration::from_secs(1);
    while threads() != baseline && Instant::now() < limit {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(threads(), baseline);
    report("after");
    assert_eq!(fds(), before);
}
