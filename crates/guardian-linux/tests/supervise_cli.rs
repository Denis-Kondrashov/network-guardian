use std::{
    fs::File,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn run(args: &[&str], sink: Stdio) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ng-linux"));
    let mut child = cmd
        .args(args)
        .stdin(Stdio::null())
        .stdout(sink)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Stream while the CLI runs. A complete JSON stream can exceed pipe capacity.
    let reader = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut out = String::new();
            pipe.read_to_string(&mut out).unwrap();
            out
        })
    });
    let deadline = Instant::now() + Duration::from_secs(12);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("CLI timeout");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        reader.map(|r| r.join().unwrap()).unwrap_or_default(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn streamed_events_confirm_recovery_and_complete_cleanup() {
    let (code, out, err) = run(&["supervise", "--json"], Stdio::piped());
    assert_eq!(code, 0, "{err}");
    assert!(err.is_empty());
    let rows: Vec<_> = out.lines().collect();
    assert!(rows.iter().all(|line| line.starts_with('{')
        && line.ends_with('}')
        && line.contains(r#""network_protection":false"#)));
    let events: Vec<_> = rows
        .iter()
        .map(|s| {
            s.split(r#""event":""#)
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
        })
        .collect();
    for (label, count) in [
        ("Started", 4),
        ("Running", 4),
        ("Exited", 4),
        ("Stopped", 3),
        ("UnexpectedExit", 1),
        ("RestartScheduled", 1),
        ("RestartAttempted", 1),
        ("Restarted", 1),
    ] {
        assert_eq!(events.iter().filter(|e| **e == label).count(), count);
    }
    for row in rows
        .iter()
        .filter(|row| row.contains(r#""event":"Started""#))
    {
        let pid = row
            .split(r#""pid":"#)
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .parse::<u32>()
            .unwrap();
        assert!(!Path::new(&format!("/proc/{pid}")).try_exists().unwrap());
    }
    assert!(rows
        .last()
        .unwrap()
        .contains(r#""neighbors_unchanged":true,"remaining":0"#));
}

#[test]
fn human_output_and_argument_errors() {
    let (code, out, err) = run(&["supervise"], Stdio::piped());
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("Uptime ms")
            && out.contains("A восстановлен")
            && out.contains("Сетевая защита не активирована")
    );
    for args in [
        &["supervise", "other"][..],
        &["supervise", "--json", "bad"],
        &["supervise", "--exec"],
    ] {
        let (code, out, err) = run(args, Stdio::piped());
        assert_eq!(code, 2);
        assert!(out.is_empty() && err.contains("Неверные аргументы"));
    }
}

#[test]
fn output_failure_during_supervision_is_reported() {
    let full = File::options().write(true).open("/dev/full").unwrap();
    let (code, _, err) = run(&["supervise", "--json"], full.into());
    assert_eq!(code, 1);
    assert!(err.starts_with("ng-linux: ") && !err.contains("panicked"));
}
