use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

struct Home(PathBuf);
impl Home {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ng-user-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn cli(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ng-linux"));
        cmd.env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", self.0.join("settings"))
            .env("XDG_STATE_HOME", self.0.join("status"));
        cmd
    }
    fn path(&self) -> PathBuf {
        self.0.join("settings/network-guardian/config.toml")
    }
    fn run(&self, args: &[&str]) -> String {
        let output = self.cli().args(args).output().unwrap();
        success(output)
    }
    fn json(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        serde_json::from_str(&out).unwrap()
    }
    fn fail(&self, args: &[&str], code: i32) {
        let out = self.cli().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(code));
        assert!(out.stdout.is_empty() && !out.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"));
    }
}
fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout).unwrap()
}
impl Drop for Home {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn independent_invocations_keep_ids_and_settings() {
    let h = Home::new();
    h.fail(&["config", "validate"], 1);
    assert!(!h.path().exists());
    h.run(&["config", "init"]);
    for name in ["Germany", "USA", "France"] {
        h.run(&["route", "add", name]);
    }
    let first = h.json(&["route", "list", "--json"]);
    h.run(&["route", "rename", "Germany", "Europe"]);
    h.run(&["route", "set", "USA", "--auto-restart", "false"]);
    h.run(&["route", "set", "USA", "--initial-delay", "2"]);
    h.run(&["route", "set", "USA", "--max-delay", "30"]);
    h.run(&["route", "set", "USA", "--stable-secs", "15"]);
    h.run(&["route", "disable", "France"]);
    h.run(&["config", "init"]);
    let new = h.json(&["route", "list", "--json"]);
    for i in 0..3 {
        assert_eq!(new["routes"][i]["id"], first["routes"][i]["id"]);
    }
    assert_eq!(new["routes"][0]["name"], "Europe");
    assert_eq!(new["routes"][0]["recovery"], first["routes"][0]["recovery"]);
    assert_eq!(new["routes"][1]["recovery"]["stable_secs"], 15);
    assert_eq!(new["routes"][1]["recovery"]["auto_restart"], false);
    assert_eq!(new["routes"][1]["recovery"]["max_delay_secs"], 30);
    assert_eq!(new["routes"][1]["recovery"]["initial_delay_secs"], 2);
    assert_eq!(new["routes"][2]["enabled"], false);
    assert_eq!(h.json(&["config", "validate", "--json"])["valid"], true);
    assert_eq!(h.json(&["state", "show", "--json"])["observed"], "unknown");
    assert!(h.run(&["route", "list"]).contains("unconfigured"));
}

#[test]
fn concurrent_cli_writers_preserve_both_edits() {
    let h = Home::new();
    h.run(&["config", "init"]);
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(h.path().with_file_name("store.lock"))
        .unwrap();
    lock.lock().unwrap();
    let spawn = |name| {
        h.cli()
            .args(["route", "add", name])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let a = spawn("A");
    let b = spawn("B");
    drop(lock);
    for child in [a, b] {
        success(child.wait_with_output().unwrap());
    }
    let list = h.json(&["route", "list", "--json"]);
    assert_eq!(list["revision"], 3);
    let rows = list["routes"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0]["id"], rows[1]["id"]);
    assert_ne!(rows[0]["name"], rows[1]["name"]);
}

#[test]
fn xdg_absolute_and_home_fallback_are_isolated() {
    let h = Home::new();
    let paths = h.json(&["config", "path", "--json"]);
    assert_eq!(paths["config"], h.path().to_str().unwrap());
    assert_eq!(
        paths["state"],
        h.0.join("status/network-guardian/state.toml")
            .to_str()
            .unwrap()
    );
    let out = h
        .cli()
        .env("XDG_CONFIG_HOME", "relative")
        .env_remove("XDG_STATE_HOME")
        .args(["config", "path", "--json"])
        .output()
        .unwrap();
    let paths: Value = serde_json::from_str(&success(out)).unwrap();
    assert_eq!(
        paths["config"],
        h.0.join(".config/network-guardian/config.toml")
            .to_str()
            .unwrap()
    );
    assert_eq!(
        paths["state"],
        h.0.join(".local/state/network-guardian/state.toml")
            .to_str()
            .unwrap()
    );
    assert!(!h.path().exists());
}

#[test]
fn unicode_quote_and_path_like_names_have_safe_json_and_no_file_effects() {
    let h = Home::new();
    h.run(&["config", "init"]);
    let name = "../Берлин \"A\" \\ 莫斯科";
    h.run(&["route", "add", name]);
    assert_eq!(
        h.json(&["config", "show", "--json"])["routes"][0]["name"],
        name
    );
    assert_eq!(h.json(&["route", "show", name, "--json"])["name"], name);
    assert_eq!(fs::read_dir(h.0.join("settings")).unwrap().count(), 1);
    assert_eq!(
        fs::metadata(h.path()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(h.path().parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn removal_requires_disabled_route_and_changes_the_next_id() {
    let h = Home::new();
    h.run(&["config", "init"]);
    h.run(&["route", "add", "a"]);
    h.fail(&["route", "remove", "a"], 1);
    h.run(&["route", "disable", "a"]);
    h.run(&["route", "enable", "a"]);
    h.fail(&["route", "remove", "a"], 1);
    h.run(&["route", "disable", "a"]);
    h.run(&["route", "remove", "a"]);
    h.fail(&["route", "show", "a"], 1);
    h.run(&["route", "add", "a"]);
    assert_eq!(h.json(&["route", "show", "a", "--json"])["id"], 2);
}

#[test]
fn invalid_commands_and_corruption_never_reset_data() {
    let h = Home::new();
    h.run(&["config", "init"]);
    h.run(&["route", "add", "a"]);
    h.run(&["route", "add", "b"]);
    h.fail(&["route", "set", "a", "--auto-restart", "yes"], 2);
    h.fail(&["route", "remove", "a", "extra"], 2);
    h.fail(&["route", "rename", "a", "b"], 1);
    h.fail(&["route", "set", "b", "--stable-secs", "0"], 1);
    fs::write(h.path(), b"not TOML").unwrap();
    h.fail(&["config", "init"], 1);
    h.fail(&["config", "validate"], 1);
    h.fail(&["config", "restore"], 2);
    assert_eq!(fs::read(h.path()).unwrap(), b"not TOML");
    h.run(&["config", "restore", "--confirm"]);
    assert_eq!(
        h.json(&["route", "list", "--json"])["routes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn refused_access_and_symlinks_do_not_overwrite_files() {
    let h = Home::new();
    h.run(&["config", "init"]);
    let data = fs::read(h.path()).unwrap();
    let target = h.0.join("user-data");
    fs::rename(h.path(), &target).unwrap();
    symlink(&target, h.path()).unwrap();
    h.fail(&["route", "add", "test"], 1);
    h.fail(&["config", "init"], 1);
    assert_eq!(fs::read(&target).unwrap(), data);
    let out = h
        .cli()
        .env("XDG_CONFIG_HOME", "/proc/self/nonexistent")
        .args(["config", "init"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn refuses_to_initialize_inside_a_checkout() {
    let h = Home::new();
    fs::create_dir(h.0.join(".git")).unwrap();
    fs::write(h.0.join(".git/HEAD"), "ref: refs/heads/test").unwrap();
    h.fail(&["config", "init"], 1);
    assert!(!h.path().exists());
}

#[test]
fn application_cli_persists_tree_rules_and_requires_confirmations() {
    let h = Home::new();
    assert!(h.run(&["app", "--help"]).contains("remove NAME --confirm"));
    assert!(!h.path().exists());
    h.run(&["config", "init"]);
    for route in ["Germany", "USA", "France", "Netherlands"] {
        h.run(&["route", "add", route]);
    }
    for (name, route, path) in [
        ("Chrome", "Germany", "/opt/test/chrome"),
        ("Firefox", "USA", "/opt/test/firefox"),
        ("VSCode", "Germany", "/opt/test/code"),
        ("Git", "USA", "/opt/test/git"),
        ("Telegram", "Netherlands", "/opt/test/telegram"),
    ] {
        h.run(&["app", "add", name, "--route", route, "--path", path]);
    }
    let all = h.json(&["app", "list", "--json"]);
    assert_eq!(all["applications"].as_array().unwrap().len(), 5);
    let de = h.json(&["app", "list", "--route", "Germany", "--json"]);
    assert_eq!(
        de["applications"],
        serde_json::json!([all["applications"][0], all["applications"][2]])
    );
    let chrome = &de["applications"][0];
    assert_eq!(chrome["selector"]["platform"], "Linux");
    assert_eq!(chrome["selector"]["path"], "/opt/test/chrome");
    assert_eq!(chrome["scope"], "ProcessTree");
    assert_eq!(chrome["identity"], "unverified");
    assert_eq!(chrome["application_state"], "Unknown");
    assert_eq!(chrome["observed"], "Unknown");
    h.run(&["route", "rename", "Germany", "Europe"]);
    let show = || h.json(&["app", "show", "Chrome", "--json"]);
    let renamed = show();
    assert_eq!(renamed["id"], chrome["id"]);
    assert_eq!(renamed["route_id"], chrome["route_id"]);
    assert_eq!(renamed["route_name"], "Europe");
    h.run(&["app", "set", "Chrome", "--route", "France"]);
    h.run(&["route", "disable", "France"]);
    let blocked = show();
    assert_eq!(blocked["desired"]["RouteDisabled"], 3);
    assert_eq!(blocked["enabled"], true);
    assert_eq!(blocked["route_enabled"], false);
    assert!(h
        .run(&["app", "show", "Chrome"])
        .contains("маршрут отключён"));
    h.fail(&["route", "remove", "France"], 1);
    h.fail(
        &[
            "app",
            "add",
            "same",
            "--route",
            "USA",
            "--path",
            "/opt/test/chrome",
        ],
        1,
    );
    h.fail(&["app", "set", "Chrome", "--route", "missing"], 1);
    h.fail(&["app", "list", "--route", "missing"], 1);
    h.fail(&["app", "disable", "Chrome"], 2);
    h.fail(&["app", "remove", "Chrome"], 2);
    h.fail(&["app", "remove", "Chrome", "--confirm", "other"], 2);
    assert_eq!(show(), blocked);
    h.run(&["app", "disable", "Chrome", "--confirm"]);
    assert_eq!(show()["desired"], "RuleDisabled");
    h.fail(&["route", "remove", "France"], 1);
    h.run(&["app", "enable", "Chrome"]);
    assert_eq!(show()["enabled"], true);
    h.run(&["app", "rename", "Chrome", "Браузер"]);
    let new = h.json(&["app", "show", "Браузер", "--json"]);
    assert_eq!(new["id"], chrome["id"]);
    assert_eq!(new["route_id"], 3);
    h.run(&["app", "remove", "Браузер", "--confirm"]);
    h.fail(&["app", "show", "Браузер"], 1);
    h.run(&["route", "remove", "France"]);
    assert_eq!(h.json(&["app", "validate", "--json"])["applications"], 4);
}

#[test]
fn application_cli_migrates_only_on_edit_and_can_restore_v1_settings() {
    let h = Home::new();
    h.run(&["config", "init"]);
    let legacy = b"version = 1\nrevision = 8\nnext_id = 4\nservers = []\nroutes = []\n[settings]\nenable_new_routes = true\n";
    fs::write(h.path(), legacy).unwrap();
    h.run(&["app", "list"]);
    h.run(&["app", "validate"]);
    h.run(&["config", "show"]);
    assert_eq!(fs::read(h.path()).unwrap(), legacy);
    h.run(&["route", "add", "A"]);
    assert_eq!(h.json(&["config", "show", "--json"])["version"], 2);
    h.run(&["config", "restore", "--confirm"]);
    let restored = h.json(&["config", "show", "--json"]);
    assert_eq!(restored["routes"], serde_json::json!([]));
    assert_eq!(restored["next_id"], 5);
    assert_eq!(restored["revision"], 10);
}

#[test]
fn concurrent_application_writers_and_invalid_input_do_not_lose_data() {
    let h = Home::new();
    h.run(&["config", "init"]);
    h.run(&["route", "add", "A"]);
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(h.path().with_file_name("store.lock"))
        .unwrap();
    lock.lock().unwrap();
    let children = ["one", "two"].map(|name| {
        h.cli()
            .args([
                "app",
                "add",
                name,
                "--path",
                &format!("/{name}"),
                "--route",
                "A",
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    });
    drop(lock);
    for child in children {
        success(child.wait_with_output().unwrap());
    }
    let list = h.json(&["app", "list", "--json"]);
    assert_eq!(list["revision"], 4);
    assert_eq!(list["applications"][0]["id"], 1);
    assert_eq!(list["applications"][1]["id"], 2);
    for name in ["one", "two"] {
        assert_eq!(h.json(&["app", "show", name, "--json"])["name"], name);
    }
    fs::write(h.path(), "version = 2\ninvalid = true").unwrap();
    h.fail(&["app", "validate"], 1);
    h.fail(&["app", "remove", "two", "--confirm"], 1);
    assert_eq!(
        fs::read_to_string(h.path()).unwrap(),
        "version = 2\ninvalid = true"
    );
}

#[test]
fn invalid_app_json_command_reports_structured_error_without_echoing_input() {
    let h = Home::new();
    h.run(&["config", "init"]);
    fs::write(h.path(), "version = 2\nprivate_test_data = 9").unwrap();
    let out = h
        .cli()
        .args(["app", "validate", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let error: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert!(!error["errors"].as_array().unwrap().is_empty());
    assert!(!error.to_string().contains("private_test_data"));
}
