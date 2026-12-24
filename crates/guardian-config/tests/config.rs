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
        valid.replace("version = 1", "version = 93"),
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
        version: VERSION,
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
