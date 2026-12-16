use std::process::Command;

#[test]
fn demo_is_repeatable_and_checks_invariants() {
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_ng-sim"))
            .arg("demo")
            .output()
            .unwrap()
    };
    let result = run();
    assert!(result.status.success());
    assert_eq!(run().stdout, result.stdout);
    let text = String::from_utf8(result.stdout).unwrap();
    let banner = "СИМУЛЯЦИЯ · Сетевая защита ОС не активирована";
    assert_eq!(text.lines().next(), Some(banner));
    assert_eq!(text.lines().last(), Some(banner));
    assert!(text.contains("Нарушений — 0"));
    assert!(text.contains("StaleEvent"));
    assert!(text.contains("Chrome → example.test → Via(A)"));
    assert!(text.contains("Git → example.test → Via(B)"));
    assert!(text.contains("доставка — нет"));
    assert!(text.contains("Срок истёк, Chrome → Block"));
}

#[test]
fn malformed_commands_do_not_echo_input() {
    for args in [
        vec![],
        vec!["unknown-synthetic"],
        vec!["demo", "unexpected"],
        vec!["__worker", "extra"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_ng-sim"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"Usage: ng-sim demo\n");
    }
}

#[test]
fn broken_output_is_an_io_failure_without_a_panic() {
    use std::process::Stdio;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_ng-sim"))
        .arg("demo")
        .stdout(Stdio::from(file))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&result.stderr).contains("panicked"));
}

#[test]
fn closed_pipes_are_reported_by_demo_and_worker() {
    for command in ["demo", "__worker"] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let result = Command::new(env!("CARGO_BIN_EXE_ng-sim"))
            .arg(command)
            .stdout(writer)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(!String::from_utf8_lossy(&result.stderr).contains("panicked"));
    }
}
