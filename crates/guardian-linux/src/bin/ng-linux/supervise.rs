//! Exercise the public API. The only injected fault is the first helper's
//! own exit. No retries or timer delivery from the UI.
use guardian::{
    domain::{Error, Group, RouteId},
    scenario::{self, A, B, C},
};
use guardian_linux::{
    EngineCommand, EngineEvent, EngineEventKind as Event, EnginePhase, EngineSnapshot,
    EngineSupervisor,
};
use std::{
    io::{self, Write},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn error(e: Error) -> io::Error {
    io::Error::other(format!("Supervisor: {e:?}"))
}
fn display(out: &mut impl Write, json: bool, event: EngineEvent) -> io::Result<()> {
    let s = event.status;
    let stats = s.stats;
    let id = s.resource.map(|id| id.get());
    let ms = event.at.as_millis();
    let uptime = s.uptime.as_millis();
    let delay = s.delay.map(|d| d.as_micros().div_ceil(1000));
    let exit = stats.last_exit.and_then(|s| s.code());
    if json {
        fn number<T: ToString>(v: Option<T>) -> String {
            v.map_or_else(|| "null".into(), |n| n.to_string())
        }
        writeln!(
            out,
            r#"{{"ms":{},"event":"{:?}","route":"{}","resource_id":{},"pid":{},"generation":{},"state":"{:?}","groups":{},"recoveries":{},"stable":{},"uptime_ms":{},"delay_ms":{},"last_exit_code":{},"starts":{},"exits":{},"crashes":{},"failures":{},"detection_us":{},"delivery_us":{},"recovery_ms":{},"network_protection":false}}"#,
            ms,
            event.kind,
            s.route.0,
            number(id),
            number(s.pid),
            s.instance.generation,
            s.phase,
            s.groups,
            stats.recoveries,
            s.stable,
            uptime,
            number(delay),
            number(exit),
            stats.starts,
            stats.exits,
            stats.crashes,
            stats.failures,
            number(stats.detection.map(|d| d.as_micros())),
            number(stats.delivery.map(|d| d.as_micros())),
            number(stats.recovery_time.map(|d| d.as_millis()))
        )?;
    } else {
        let id = id.map_or_else(|| "-".into(), |v| v.to_string());
        let pid = s.pid.map_or_else(|| "-".into(), |v| v.to_string());
        write!(
            out,
            "{ms:>5}  {:<17}  {:>5} {id:>11} {pid:>8} {:>10}  {:<9} {:>6} {:>8} {uptime:>9}",
            format!("{:?}", event.kind),
            s.route.0,
            s.instance.generation,
            format!("{:?}", s.phase),
            s.groups,
            stats.recoveries
        )?;
        match event.kind {
            Event::RestartScheduled => write!(out, "  через {} мс", delay.unwrap_or_default())?,
            Event::Exited => write!(
                out,
                "  {}",
                stats.last_exit.map_or(String::new(), |e| e.to_string())
            )?,
            _ => (),
        }
        writeln!(out)?;
    }
    out.flush()
}

fn unchanged(old: &EngineSnapshot, new: &EngineSnapshot) -> bool {
    old.status.pid == new.status.pid
        && old.status.resource == new.status.resource
        && old.status.instance == new.status.instance
        && old.users == new.users
        && new.status.phase == EnginePhase::Running
        && new.status.stats.starts == 1
}

pub fn run(exe: &Path, out: &mut impl Write, json: bool) -> io::Result<()> {
    let exe = exe.to_owned();
    let groups = |range: std::ops::RangeInclusive<u32>| {
        range.map(|n| Group::Tree(scenario::pid(n))).collect()
    };
    let mut supervisor = EngineSupervisor::new(
        scenario::profile(),
        vec![(A, groups(1..=3)), (B, groups(4..=5)), (C, groups(6..=6))],
        move |instance| {
            let mut cmd = Command::new(&exe);
            cmd.arg(if instance.route == A && instance.generation == 1 {
                "__engine-fail"
            } else {
                "__engine"
            });
            cmd
        },
    )
    .map_err(error)?;
    if !json {
        writeln!(
            out,
            "Собственные процессы Linux. Сетевая защита не активирована."
        )?;
        writeln!(out,"   ms  Event              Route Resource ID      PID Generation  State     Groups Restarts Uptime ms")?;
    }
    let deadline = Instant::now() + Duration::from_secs(9);
    let next = |s: &EngineSupervisor| -> io::Result<EngineEvent> {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| error(Error::Timeout))?;
        s.next_event(left)
            .map_err(error)?
            .ok_or_else(|| error(Error::Timeout))
    };
    let snapshot = |id: RouteId| supervisor.snapshot(id).map_err(error);
    let command = |id, cmd| supervisor.command(id, cmd).map_err(error);
    for id in [B, C, A] {
        command(id, EngineCommand::Start)?;
    }
    let mut initial = None;
    let mut running = 0;
    loop {
        let event = next(&supervisor)?;
        display(out, json, event)?;
        if event.kind == Event::Running {
            running += 1;
            if running == 3 {
                initial = Some([snapshot(A)?, snapshot(B)?, snapshot(C)?]);
            }
        }
        if event.kind == Event::RestartScheduled && event.status.route == A {
            for id in [B, C] {
                command(id, EngineCommand::Inspect)?;
            }
        }
        if event.kind == Event::Restarted && event.status.route == A {
            break;
        }
    }
    let [a, b, c] = initial.ok_or_else(|| error(Error::Observation))?;
    let new = snapshot(A)?;
    if new.status.resource == a.status.resource
        || new.status.instance.generation <= a.status.instance.generation
        || new.status.stats.crashes != 1
        || new.status.stats.last_exit.and_then(|s| s.code()) != Some(17)
        || new.users.len() != 3
        || !new
            .users
            .iter()
            .zip(&a.users)
            .all(|(n, o)| n.group == o.group && n.generation > o.generation)
        || !unchanged(&b, &command(B, EngineCommand::Inspect)?)
        || !unchanged(&c, &command(C, EngineCommand::Inspect)?)
    {
        return Err(error(Error::Observation));
    }
    if !json {
        writeln!(
            out,
            "A восстановлен. У B и C сохранены PID, ID, поколения и группы."
        )?;
    }
    for id in [A, B, C] {
        command(id, EngineCommand::Stop)?;
    }
    let mut stopped = 0;
    while stopped < 3 {
        let event = next(&supervisor)?;
        display(out, json, event)?;
        stopped += usize::from(event.kind == Event::Stopped);
    }
    let mut totals = [0u64; 4];
    for id in [A, B, C] {
        let s = snapshot(id)?.status.stats;
        for (n, value) in totals
            .iter_mut()
            .zip([s.starts, s.exits, s.crashes, s.recoveries])
        {
            *n += value;
        }
    }
    supervisor.shutdown().map_err(error)?;
    let [starts, exits, crashes, recoveries] = totals;
    if totals != [4, 4, 1, 1] {
        return Err(error(Error::Observation));
    }
    if json {
        writeln!(
            out,
            r#"{{"event":"Summary","starts":{starts},"exits":{exits},"crashes":{crashes},"recoveries":{recoveries},"neighbors_unchanged":true,"remaining":0,"network_protection":false}}"#
        )
    } else {
        writeln!(out,"Запусков {starts}, собрано статусов {exits}, аварий {crashes}, восстановлений {recoveries}, осталось ресурсов 0.")
    }
}
