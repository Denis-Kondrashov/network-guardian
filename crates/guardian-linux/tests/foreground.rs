use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

struct Home(PathBuf);
impl Home {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ng-run-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let h = Self(dir);
        h.edit(&["config", "init"]);
        h.edit(&["route", "add", "Берлин"]);
        h
    }
    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ng-linux"));
        cmd.env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", self.0.join("c"))
            .env("XDG_STATE_HOME", self.0.join("s"))
            .stdin(Stdio::null());
        cmd
    }
    fn edit(&self, args: &[&str]) {
        let out = self.cmd().args(args).output().unwrap();
        assert!(out.status.success(), "{:?}", out.stderr);
    }
    fn run(&self) -> Session {
        let mut child = self
            .cmd()
            .args(["run", "--local-engine", "--json"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in lines {
                if tx.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Session(child, rx)
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}

struct Session(Child, mpsc::Receiver<String>);
impl Session {
    fn send(&mut self, input: &str) {
        writeln!(self.0.stdin.as_mut().unwrap(), "{input}").unwrap();
    }
    fn event(&self, name: &str) -> Value {
        let end = Instant::now() + Duration::from_secs(6);
        loop {
            let line = self
                .1
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .unwrap();
            let value: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(value["network_protection"], false);
            assert_eq!(value["mode"], "local-engine");
            if value["event"] == name {
                return value;
            }
            assert!(Instant::now() < end);
        }
    }
    fn finish(&mut self) {
        let end = self.event("Shutdown");
        for k in ["remaining", "timers", "running"] {
            assert_eq!(end[k], 0)
        }
        let deadline = Instant::now() + Duration::from_secs(4);
        while self.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert!(self.0.wait().unwrap().success());
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

#[test]
fn foreground_commands_edit_from_second_terminal_and_clean_up() {
    let h = Home::new();
    let mut s = h.run();
    let first = s.event("Running");
    let pid = first["pid"].as_u64().unwrap();
    assert!(Path::new(&format!("/proc/{pid}")).exists());
    let other = h.cmd().args(["run", "--local-engine"]).output().unwrap();
    assert_eq!(other.status.code(), Some(1));
    assert!(String::from_utf8(other.stderr).unwrap().contains("занят"));
    h.edit(&["route", "rename", "Берлин", "Europe"]);
    s.send("reload");
    assert_eq!(s.event("Reload")["changed"], true);
    let row = &s.event("Status")["routes"][0];
    assert_eq!(row["name"], "Europe");
    assert_eq!(row["pid"], pid);
    assert_eq!(row["configuration_status"], "unconfigured");
    assert_eq!(row["transport_ready"], false);
    assert_eq!(row["route_confirmed"], false);
    s.send("stop 1");
    s.event("Stopped");
    s.send("reload");
    assert_eq!(s.event("Reload")["changed"], false);
    assert_eq!(s.event("Status")["routes"][0]["desired_running"], false);
    s.send("start 1");
    let second = s.event("Running");
    assert!(second["generation"].as_u64().unwrap() > 1);
    s.send("restart 1");
    let last = s.event("Running");
    assert_eq!(last["starts"], 3);
    s.send("status 1");
    assert_eq!(s.event("Status")["routes"][0]["pid"], last["pid"]);
    s.send("status 99");
    s.event("Error");
    s.send("quit");
    s.finish();
    for row in [first, second, last] {
        assert!(!Path::new(&format!("/proc/{}", row["pid"])).exists());
    }
    let mut next = h.run();
    assert_eq!(
        next.event("Local")["previous_history"]["routes"][0]["exits"],
        3
    );
    assert_eq!(next.event("Running")["exits"], 0);
    next.0.stdin.take();
    next.finish();
}

#[test]
fn abrupt_owner_loss_releases_profile_and_closes_private_pipe() {
    let h = Home::new();
    let mut s = h.run();
    let pid = s.event("Running")["pid"].as_u64().unwrap();
    s.0.kill().unwrap();
    s.0.wait().unwrap();
    let mut next = h.run();
    assert_eq!(next.event("Running")["starts"], 1);
    let deadline = Instant::now() + Duration::from_secs(3);
    // The OS may not have reaped an orphan immediately. A zombie is dead.
    while let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        if stat.contains(") Z ") {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    next.send("quit");
    next.finish();
}

#[test]
fn local_mode_requires_opt_in_and_handles_output_failure() {
    let h = Home::new();
    for args in [
        &["run"][..],
        &["run", "--json"],
        &["run", "--local-engine", "--exec"],
        &["run", "--local-engine", "--json", "x"],
    ] {
        assert_eq!(h.cmd().args(args).output().unwrap().status.code(), Some(2));
    }
    let full = fs::File::options().write(true).open("/dev/full").unwrap();
    let out = h
        .cmd()
        .args(["run", "--local-engine"])
        .stdout(full)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!String::from_utf8(out.stderr).unwrap().contains("panicked"));
    let out = h.cmd().args(["run", "--local-engine"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Сетевая защита не активирована") && text.contains("Берлин"));
}

#[test]
fn foreground_reports_app_only_reload_without_changing_the_engine() {
    let h = Home::new();
    let mut s = h.run();
    let first = s.event("Running");
    h.edit(&[
        "app",
        "add",
        "IDE",
        "--route",
        "Берлин",
        "--path",
        "/opt/test/ide",
    ]);
    s.send("reload");
    let report = s.event("Reload");
    assert_eq!(report["changed_applications"], serde_json::json!([1]));
    assert_eq!(report["routes_changed"], false);
    assert_eq!(report["recovery_changed"], false);
    let status = s.event("Status");
    let route = &status["routes"][0];
    assert_eq!(route["pid"], first["pid"]);
    assert_eq!(route["generation"], first["generation"]);
    assert_eq!(route["groups"], 0);
    s.send("quit");
    s.finish();
}

#[test]
fn application_commands_separate_saved_records_from_unknown_membership() {
    let h = Home::new();
    h.edit(&[
        "app",
        "add",
        "Editor",
        "--route",
        "Берлин",
        "--path",
        "/opt/test/editor",
    ]);
    let mut s = h.run();
    s.send("apps");
    let rows = s.event("Apps");
    let a = &rows["applications"][0];
    assert_eq!(a["assignment"]["observed"], "Unknown");
    assert_eq!(a["assignment"]["desired"]["Strict"], 1);
    assert_eq!(a["instances"], serde_json::json!([]));
    s.send("app status 1");
    assert_eq!(s.event("AppStatus")["applications"][0], *a);
    s.send("groups");
    assert_eq!(s.event("Groups")["groups"], serde_json::json!([]));
    for cmd in [
        "app status 2",
        "group status 1",
        "group tree 7",
        "group tree -1",
        "app status text",
        "group start 1",
    ] {
        s.send(cmd);
        assert!(s.event("Error")["message"].is_string());
    }
    h.edit(&["route", "disable", "Берлин"]);
    s.send("reload");
    let row = s.event("Status");
    assert_eq!(row["managed_groups"], 0);
    assert_eq!(row["network_ready"], false);
    s.send("apps");
    assert_eq!(
        s.event("Apps")["applications"][0]["assignment"]["desired"]["RouteDisabled"],
        1
    );
    s.send("help");
    assert!(s.event("Help")["message"]
        .as_str()
        .unwrap()
        .contains("group tree ID"));
    s.send("quit");
    s.finish();
}

#[test]
fn text_client_reports_unknown_and_missing_groups() {
    let h = Home::new();
    h.edit(&[
        "app",
        "add",
        "Editor",
        "--route",
        "Берлин",
        "--path",
        "/opt/test/editor",
    ]);
    let mut child = h
        .cmd()
        .args(["run", "--local-engine"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.take().unwrap(),
        "apps\napp status 1\ngroups\ngroup tree 1\nquit"
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Editor → Берлин") && text.contains("наблюдение Unknown"));
    assert!(text.contains("групп 0") && text.contains("Неизвестный ID группы"));
}
