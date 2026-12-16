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
