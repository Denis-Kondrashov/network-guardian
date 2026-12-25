use guardian::domain::{RouteId, ServerId};
use guardian::runtime::{ENGINE_STABLE_SECS, RECOVERY_DELAYS};
use guardian_config::*;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture {
    root: PathBuf,
    store: Store,
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "ng-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let store = Store::new(root.join("config"), root.join("state"));
        Self { root, store }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn initialization_is_explicit_and_idempotent() {
    let f = Fixture::new();
    let s = &f.store;
    assert!(matches!(s.load(), Err(Error::Missing)));
    assert_eq!(s.init().unwrap(), (Config::default(), true));
    let c = s.change(Change::Add("France")).unwrap();
    let before = fs::read(s.config_path()).unwrap();
    assert_eq!(s.init().unwrap(), (c, false));
    assert_eq!(before, fs::read(s.config_path()).unwrap());
    assert_ne!(s.config_path().parent(), s.state_path().parent());
}

#[test]
fn names_are_data_and_unicode_round_trips() {
    let mut c = Config::default();
    for name in ["Москва", "東京", "../a", "A \"β\" \\ 1"] {
        c = c.changed(Change::Add(name)).unwrap();
        assert_eq!(
            Config::from_toml(c.to_toml().unwrap().as_bytes()).unwrap(),
            c
        );
    }
    for name in [
        "",
        " ",
        "A\nB",
        "\u{0000}",
        "x\u{202e}",
        " Москва",
        "МОСКВА",
        &"я".repeat(129),
    ] {
        assert!(c.changed(Change::Add(name)).is_err());
    }
    assert!(c.changed(Change::Rename("Москва", "東京")).is_err());
}

#[test]
fn id_survives_rename_and_is_not_reused_after_removal() {
    let c = Config::default().changed(Change::Add("germany")).unwrap();
    let old = c.route("germany").unwrap();
    let c = c.changed(Change::Rename("germany", "europe")).unwrap();
    let new = c.route("europe").unwrap();
    assert_eq!(old.id, new.id);
    assert_eq!(new.core_id().unwrap(), RouteId('A'));
    assert!(c.changed(Change::Remove("europe")).is_err());
    let c = c
        .changed(Change::Enable("europe", false))
        .unwrap()
        .changed(Change::Remove("europe"))
        .unwrap();
    let c = c.changed(Change::Add("europe")).unwrap();
    assert_ne!(c.route("europe").unwrap().id, old.id);
}

#[test]
fn dependencies_and_duplicate_ids_are_checked() {
    let mut c = Config::default()
        .changed(Change::Add("a"))
        .unwrap()
        .changed(Change::Add("b"))
        .unwrap();
    c.settings.default_route = Some(3);
    assert!(c.validate().is_err());
    c.settings.default_route = Some(1);
    c.routes[0].enabled = false;
    assert!(c.changed(Change::Remove("a")).is_err());
    c.routes[1].id = 1;
    assert!(c.validate().is_err());
    c.routes[1].id = 2;
    c.next_id = 2;
    assert!(c.validate().is_err());
    c.next_id = 3;
    c.validate().unwrap();
}

#[test]
fn optional_server_is_separate_from_route_and_does_not_imply_readiness() {
    let mut c = Config::default().changed(Change::Add("new")).unwrap();
    assert!(c.routes[0].spec().unwrap().is_none());
    c.routes[0].server_id = Some(9);
    assert!(c.validate().is_err());
    c.servers.push(ServerRef { id: 9 });
    c.validate().unwrap();
    assert_eq!(c.routes[0].spec().unwrap().unwrap().hops, vec![ServerId(9)]);
    assert_eq!(c.routes[0].configuration_status(), "server_unconfigured");
    c.servers.push(ServerRef { id: 9 });
    assert!(c.validate().is_err());
}

#[test]
fn recovery_defaults_match_core_and_edits_are_local() {
    let c = Config::default()
        .changed(Change::Add("a"))
        .unwrap()
        .changed(Change::Add("b"))
        .unwrap();
    let p = c.routes[1].recovery;
    assert_eq!(p.initial_delay_secs, RECOVERY_DELAYS[0]);
    assert_eq!(Some(&p.max_delay_secs), RECOVERY_DELAYS.last());
    assert_eq!(p.stable_secs, ENGINE_STABLE_SECS);
    for v in [
        RecoveryOption::Initial(0),
        RecoveryOption::Initial(61),
        RecoveryOption::Maximum(0),
        RecoveryOption::Maximum(61),
        RecoveryOption::Stable(0),
        RecoveryOption::Stable(86401),
    ] {
        assert!(c.changed(Change::Recovery("b", v)).is_err());
    }
    let edited = c
        .changed(Change::Recovery("b", RecoveryOption::Initial(5)))
        .unwrap();
    assert!(edited
        .changed(Change::Recovery("b", RecoveryOption::Maximum(2)))
        .is_err());
    assert_eq!(edited.routes[0], c.routes[0]);
    assert_ne!(edited.routes[1], c.routes[1]);
}

#[test]
fn invalid_or_future_schema_cannot_be_silently_repaired() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    s.change(Change::Add("one")).unwrap();
    let backup = fs::read(s.backup_path()).unwrap();
    let valid = fs::read_to_string(s.config_path()).unwrap();
    for bad in [
        String::new(),
        valid.replace("version = 2", "version = 93"),
        valid.replace("enabled = true", "enabled = true\nenabled = false"),
        format!("{valid}\nsecret = 'x'"),
        valid.replace("id = 1\nname", "id = 0\nname"),
        valid.replace("enabled = true", "enabled = 1"),
    ] {
        fs::write(s.config_path(), &bad).unwrap();
        assert!(s.load().is_err());
        assert!(s.init().is_err());
        assert!(s.change(Change::Add("bad")).is_err());
        assert_eq!(fs::read_to_string(s.config_path()).unwrap(), bad);
        assert_eq!(fs::read(s.backup_path()).unwrap(), backup);
    }
    fs::write(s.config_path(), "version = 99").unwrap();
    assert!(matches!(s.restore(), Err(Error::Version(99))));
}

#[test]
fn oversized_and_non_utf8_input_fail() {
    assert!(Config::from_toml(&[0xff]).is_err());
    assert!(Config::from_toml(&vec![b' '; MAX_BYTES + 1]).is_err());
    let f = Fixture::new();
    f.store.init().unwrap();
    fs::write(f.store.config_path(), vec![0; MAX_BYTES + 1]).unwrap();
    assert!(f.store.load().is_err());
}

#[test]
fn explicit_restore_from_corruption_preserves_bytes_and_allocation_fence() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    let first = s.change(Change::Add("a")).unwrap();
    let last = s.change(Change::Add("b")).unwrap();
    fs::write(s.config_path(), b"corrupt\xff").unwrap();
    assert!(s.load().is_err());
    let (restored, saved) = s.restore().unwrap();
    assert_eq!(fs::read(saved.unwrap()).unwrap(), b"corrupt\xff");
    assert_eq!(first.routes, restored.routes);
    assert!(restored.revision > last.revision);
    let c = s.change(Change::Add("c")).unwrap();
    assert!(c.routes[1].id > last.routes[1].id);
    assert_eq!(s.load().unwrap(), c);
}

#[test]
fn missing_primary_with_previous_data_requires_explicit_restore() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    s.change(Change::Add("a")).unwrap();
    fs::remove_file(s.config_path()).unwrap();
    assert!(s.init().is_err());
    assert!(!s.config_path().exists());
    assert!(s.restore().unwrap().0.routes.is_empty());
}

#[test]
fn stale_gui_snapshot_cannot_overwrite_later_changes() {
    let f = Fixture::new();
    let (c, _) = f.store.init().unwrap();
    let new = f.store.change(Change::Add("a")).unwrap();
    assert!(matches!(
        f.store.update(Some(c.revision), Change::Add("b")),
        Err(Error::Conflict)
    ));
    assert_eq!(f.store.load().unwrap(), new);
}

#[test]
fn history_is_separate_diagnostic_input_and_never_a_live_report() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    let c = s.change(Change::Add("a")).unwrap();
    let old = s.history().unwrap();
    let h = History {
        version: HISTORY_VERSION,
        config_revision: c.revision,
        routes: vec![LastSeen {
            id: 1,
            generation: 3,
            exits: 2,
        }],
    };
    s.save_history(old.as_ref(), &h).unwrap();
    assert_eq!(s.history().unwrap().as_ref(), Some(&h));
    assert!(matches!(
        s.save_history(old.as_ref(), &h),
        Err(Error::Conflict)
    ));
    let changed = s.change(Change::Rename("a", "renamed")).unwrap();
    assert!(s.save_history(Some(&h), &h).is_err());
    let mut forged = fs::read_to_string(s.state_path()).unwrap();
    forged.push_str("\nprotected = true\n");
    fs::write(s.state_path(), forged).unwrap();
    assert!(s.history().is_err());
    assert_eq!(s.load().unwrap(), changed);
}

#[test]
fn corrupted_backup_and_unknown_files_are_left_alone() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    let unrelated = s.config_path().with_file_name(".pending-unknown");
    fs::write(&unrelated, "keep").unwrap();
    fs::write(s.backup_path(), "something else").unwrap();
    assert!(s.change(Change::Add("a")).is_err());
    assert!(s.restore().is_err());
    assert_eq!(s.load().unwrap(), Config::default());
    assert_eq!(fs::read(s.backup_path()).unwrap(), b"something else");
    assert_eq!(fs::read(unrelated).unwrap(), b"keep");
}

#[test]
fn many_routes_can_be_read_as_one_validated_document() {
    let mut c = Config::default();
    for i in 0..128 {
        c = c.changed(Change::Add(&format!("R{i}"))).unwrap();
    }
    let restored = Config::from_toml(c.to_toml().unwrap().as_bytes()).unwrap();
    assert_eq!(restored, c);
}

#[test]
fn init_can_resume_after_primary_publication_without_replacing_history() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    let expected = s.change(Change::Add("keep")).unwrap();
    fs::remove_file(s.state_path()).unwrap();
    assert_eq!(s.init().unwrap(), (expected.clone(), false));
    assert_eq!(
        s.history().unwrap().unwrap().config_revision,
        expected.revision
    );
    fs::write(s.state_path(), b"unknown").unwrap();
    s.init().unwrap();
    assert_eq!(fs::read(s.state_path()).unwrap(), b"unknown");
}

#[test]
fn invalid_id_counter_and_exhausted_core_range_cannot_wrap() {
    let mut c = Config {
        next_id: u32::MAX,
        ..Config::default()
    };
    assert!(c.validate().is_err());
    c.next_id = char::MAX as u32 - 64 - 0x800;
    let last = c.changed(Change::Add("last")).unwrap();
    assert_eq!(last.routes[0].core_id().unwrap(), RouteId(char::MAX));
    assert!(last.changed(Change::Add("overflow")).is_err());
}

const LEGACY: &str = r#"version = 1
revision = 17
next_id = 9
servers = [{ id = 41 }]
[settings]
enable_new_routes = false
default_route = 3
[[routes]]
id = 3
name = "A"
server_id = 41
enabled = true
[routes.recovery]
auto_restart = false
initial_delay_secs = 5
max_delay_secs = 37
stable_secs = 88
"#;

fn add_app<'a>(name: &'a str, route: &'a str, path: &str) -> Change<'a> {
    Change::Application(AppChange::Add {
        name,
        route,
        selector: Selector::Linux { path: path.into() },
    })
}

#[test]
fn legacy_reads_and_noops_do_not_write_and_rollback_preserves_both_fences() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    fs::write(s.config_path(), LEGACY).unwrap();
    let history = fs::read(s.state_path()).unwrap();
    let c = s.load().unwrap();
    assert_eq!((c.version, c.revision, c.next_id), (2, 17, 9));
    assert!(c.applications.is_empty());
    assert_eq!(s.change(Change::Enable("A", true)).unwrap(), c);
    assert_eq!(fs::read_to_string(s.config_path()).unwrap(), LEGACY);
    assert!(!s.backup_path().exists());
    let migrated = s
        .update(Some(17), add_app("Git", "A", "/test/git"))
        .unwrap();
    assert_eq!(migrated.revision, 18);
    assert_eq!(migrated.routes, c.routes);
    assert_eq!(migrated.routes[0].server_id, Some(41));
    assert_eq!(
        migrated.routes[0].recovery,
        RecoverySettings {
            auto_restart: false,
            initial_delay_secs: 5,
            max_delay_secs: 37,
            stable_secs: 88
        }
    );
    assert_eq!(migrated.settings.default_route, Some(3));
    assert_eq!(migrated.servers, vec![ServerRef { id: 41 }]);
    assert_eq!(s.load().unwrap(), migrated);
    assert_eq!(fs::read(s.state_path()).unwrap(), history);
    assert!(matches!(
        s.update(Some(17), Change::Application(AppChange::Remove("Git"))),
        Err(Error::Conflict)
    ));
    fs::write(s.config_path(), "broken").unwrap();
    let (restored, damaged) = s.restore().unwrap();
    assert_eq!(fs::read(damaged.unwrap()).unwrap(), b"broken");
    assert_eq!(
        restored,
        Config {
            revision: 19,
            next_app_id: 2,
            ..c
        }
    );
    assert_eq!(
        s.change(add_app("Git", "A", "/test/git"))
            .unwrap()
            .applications[0]
            .id,
        ApplicationId(2)
    );
    let next = s.change(Change::Add("B")).unwrap();
    assert_eq!(next.routes[1].id, 9);
    assert!(!next.routes[1].enabled);
}

#[test]
fn legacy_backup_can_be_restored_and_unknown_versions_are_preserved() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    let backup = format!(
        "version = 1\nrevision = 18\nnext_id = 10\n[previous]\n{}",
        LEGACY
            .replace("[settings]", "[previous.settings]")
            .replace("[routes", "[previous.routes")
    );
    fs::write(s.backup_path(), &backup).unwrap();
    fs::write(s.config_path(), "version = 87").unwrap();
    assert!(matches!(s.restore(), Err(Error::Version(87))));
    assert_eq!(fs::read_to_string(s.backup_path()).unwrap(), backup);
    fs::write(s.config_path(), LEGACY).unwrap();
    let c = s.restore().unwrap().0;
    assert_eq!(
        (c.version, c.revision, c.next_id, c.next_app_id),
        (2, 19, 10, 1)
    );
    assert_eq!(c.route("A").unwrap().id, 3);
    assert_eq!(s.load().unwrap(), c);
    fs::write(s.backup_path(), "version = 42").unwrap();
    assert!(matches!(
        s.change(add_app("x", "A", "/x")),
        Err(Error::Version(42))
    ));
    assert_eq!(s.load().unwrap(), c);
    assert_eq!(fs::read_to_string(s.backup_path()).unwrap(), "version = 42");
}

#[test]
fn both_schemas_reject_unknown_fields_and_invalid_references() {
    let c = Config::from_toml(LEGACY.as_bytes())
        .unwrap()
        .changed(add_app("Git", "A", "/git"))
        .unwrap();
    let valid = c.to_toml().unwrap();
    for bad in [
        LEGACY.replace("next_id = 9", "next_id = 9\napplications = []"),
        LEGACY.replace("version = 1", "version = 2"),
        valid.replace("version = 2", "version = 1"),
        valid.replace("Linux", "Windows"),
        valid.replace("ProcessTree", "Child"),
        valid.replace("route_id = 3", "route_id = 2"),
        valid.replace("next_app_id = 2", "next_app_id = 1"),
        valid.replace("next_app_id = 2", "next_app_id = 0"),
        valid.replace("path =", "args = []\npath ="),
        valid.replace("path =", "pid = 4\npath ="),
        format!("{valid}\ndirect = true"),
    ] {
        assert_ne!(bad, valid);
        assert!(Config::from_toml(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn failed_backup_publication_and_exhausted_counters_leave_primary_intact() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    fs::write(s.config_path(), LEGACY).unwrap();
    fs::create_dir(s.backup_path()).unwrap();
    assert!(s.change(add_app("A", "A", "/x")).is_err());
    assert_eq!(fs::read_to_string(s.config_path()).unwrap(), LEGACY);
    let c = s.load().unwrap();
    for exhausted in [
        Config {
            next_app_id: u32::MAX,
            ..c.clone()
        },
        Config {
            revision: i64::MAX as u64,
            ..c
        },
    ] {
        assert!(exhausted.changed(add_app("A", "A", "/x")).is_err());
    }
}

#[test]
fn disabled_rule_still_reserves_route_and_selector() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    s.change(Change::Add("A")).unwrap();
    s.change(Change::Add("B")).unwrap();
    let c = s.change(add_app("редактор", "A", "/опт/путь")).unwrap();
    let id = c.applications[0].id;
    let renamed = s
        .change(Change::Application(AppChange::Rename("редактор", "IDE")))
        .unwrap();
    assert_eq!(renamed.application("IDE").unwrap().id, id);
    let diff = c.rule_diff(&renamed);
    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0].before.unwrap().rule, diff[0].after.unwrap().rule);
    s.change(Change::Enable("A", false)).unwrap();
    let disabled = s
        .change(Change::Application(AppChange::Enable("IDE", false)))
        .unwrap();
    assert!(s.change(Change::Remove("A")).is_err());
    assert!(s.change(add_app("other", "B", "/опт/путь")).is_err());
    assert_eq!(
        s.change(Change::Application(AppChange::Enable("IDE", false)))
            .unwrap(),
        disabled
    );
    s.change(Change::Application(AppChange::Enable("IDE", true)))
        .unwrap();
    let moved = s
        .change(Change::Application(AppChange::SetRoute("IDE", "B")))
        .unwrap();
    assert_eq!(moved.application_views(Some("B")).unwrap().len(), 1);
    assert_eq!(moved.routes, disabled.routes);
    assert_eq!(
        moved
            .assignment(id, ObservedAssignment::Unknown)
            .unwrap()
            .desired,
        DesiredAssignment::Strict(2)
    );
    s.change(Change::Remove("A")).unwrap();
    s.change(Change::Application(AppChange::Remove("IDE")))
        .unwrap();
    let new = s.change(add_app("IDE", "B", "/опт/путь")).unwrap();
    assert_ne!(new.applications[0].id, id);
    assert_eq!(s.load().unwrap(), new);
}

#[test]
fn restore_of_application_edit_is_reversible_and_does_not_reallocate_deleted_ids() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    s.change(Change::Add("A")).unwrap();
    let before = s.change(add_app("one", "A", "/one")).unwrap();
    let after = s.change(add_app("two", "A", "/two")).unwrap();
    let c = s.restore().unwrap().0;
    assert_eq!(c.applications, before.applications);
    assert_eq!(c.next_app_id, after.next_app_id);
    assert_eq!(s.restore().unwrap().0.applications, after.applications);
    s.restore().unwrap();
    assert_eq!(
        s.change(add_app("two", "A", "/two")).unwrap().applications[1].id,
        ApplicationId(3)
    );
}

#[test]
fn applications_share_the_document_size_limit() {
    let mut c = Config::default().changed(Change::Add("test")).unwrap();
    let long = "a".repeat(240);
    for i in 1..=300 {
        c.applications.push(Application {
            id: ApplicationId(i),
            name: i.to_string(),
            selector: Selector::Linux {
                path: format!("/{i}{}", format!("/{long}").repeat(16)),
            },
            rule: RoutingRule {
                route_id: 1,
                scope: Scope::ProcessTree,
                enabled: true,
            },
        });
    }
    c.next_app_id = 301;
    c.validate().unwrap();
    assert!(c.to_toml().is_err());
    c.applications.truncate(150);
    assert_eq!(
        Config::from_toml(c.to_toml().unwrap().as_bytes()).unwrap(),
        c
    );
}

#[test]
fn returning_the_previous_primary_cannot_reissue_a_reserved_application_id() {
    let f = Fixture::new();
    let s = &f.store;
    s.init().unwrap();
    let c = s.change(Change::Add("A")).unwrap();
    let published = s.change(add_app("first", "A", "/one")).unwrap();
    fs::write(s.config_path(), c.to_toml().unwrap()).unwrap();
    let new = s.change(add_app("other", "A", "/other")).unwrap();
    assert!(new.revision > published.revision);
    assert_eq!(new.applications[0].id, ApplicationId(2));
    for v in ["4294967296", "-1"] {
        let bad = format!("version = {v}");
        fs::write(s.config_path(), &bad).unwrap();
        assert!(matches!(s.restore(), Err(Error::Version(_))));
        assert_eq!(fs::read_to_string(s.config_path()).unwrap(), bad);
    }
}
