use std::{
    fs::File,
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

fn run(args: &[&str], stdout: Stdio) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ng-linux"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timeout for {args:?}");
        }
        thread::sleep(Duration::from_millis(5));
    }
    child.wait_with_output().unwrap()
}

fn successful(args: &[&str]) -> String {
    let out = run(args, Stdio::piped());
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn help_version_and_invalid_arguments_are_noninteractive() {
    assert!(successful(&["--help"]).contains("demo [--json]"));
    assert_eq!(
        successful(&["--version"]).trim(),
        concat!("ng-linux ", env!("CARGO_PKG_VERSION"))
    );
    for args in [
        &[][..],
        &["demo", "bad"],
        &["demo", "--json", "extra"],
        &["--version", "demo"],
        &["--json"],
    ] {
        let out = run(args, Stdio::piped());
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8(out.stderr)
            .unwrap()
            .contains("Неверные аргументы"));
    }
}

#[test]
fn table_shows_independent_neighbors_new_generation_and_reaped_children() {
    let out = successful(&["demo"]);
    assert!(out.contains("Сетевая защита не активирована"));
    assert!(out.contains("Stale"));
    assert!(out.contains("Собрано статусов: 4. Осталось ресурсов: 0"));
    let rows: Vec<Vec<_>> = out
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|row| matches!(row.first(), Some(&"A" | &"B" | &"C")))
        .collect();
    assert_eq!(rows.len(), 9);
    assert_eq!(&rows[1..3], &rows[4..6]);
    assert_eq!(&rows[1..3], &rows[7..9]);
    for (n, groups) in ["3", "2", "1"].into_iter().enumerate() {
        assert_eq!(&rows[n][3..], ["1", "Running", groups]);
    }
    assert_eq!(&rows[0][..3], &rows[3][..3]);
    assert_eq!(&rows[3][3..], ["1", "Exited(0)", "0"]);
    assert_ne!(rows[0][1], rows[6][1]);
    assert_eq!(&rows[6][3..], ["2", "Running", "3"]);
    for n in [0, 1, 2, 6] {
        let pid = rows[n][2].parse::<u32>().unwrap();
        assert!(pid > 0);
        assert!(!Path::new(&format!("/proc/{pid}")).try_exists().unwrap());
    }
}

#[test]
fn json_is_one_line_with_all_phases_and_no_protection_claim() {
    let out = successful(&["demo", "--json"]);
    assert_eq!(out.lines().count(), 1);
    assert!(out.starts_with(r#"{"network_protection":false,"initial":["#));
    assert_eq!(out.matches(r#""state":"Running""#).count(), 8);
    assert!(out.contains(r#""stopped":[{"route":"A""#));
    assert!(out.contains(r#""restarted":[{"route":"A""#));
    assert!(out.contains(r#""stale_rejected":true,"started":4,"reaped":4,"remaining":0"#));
    assert!(out.trim().ends_with('}'));
}

#[test]
fn full_output_device_is_a_reported_error() {
    let out = run(
        &["demo"],
        File::options()
            .write(true)
            .open("/dev/full")
            .unwrap()
            .into(),
    );
    assert_eq!(out.status.code(), Some(1));
    let error = String::from_utf8(out.stderr).unwrap();
    assert!(error.starts_with("ng-linux: "));
    assert!(!error.contains("panicked"));
}
