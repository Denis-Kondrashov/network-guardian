//! Local wall-clock samples for the Store, including backup and sync on edits.
use guardian_config::{AppChange, Change, Config, Selector, Store};
use std::{fs, time::Instant};

fn sample(store: &Store, count: usize) -> guardian_config::Result<()> {
    let routes = ["Germany", "USA", "France", "Netherlands"];
    let mut profile = Config::default();
    for name in routes {
        profile = profile.changed(Change::Add(name))?;
    }
    for index in 0..count {
        profile = profile.changed(Change::Application(AppChange::Add {
            name: &format!("app{index}"),
            route: routes[index % routes.len()],
            selector: Selector::Linux {
                path: format!("/opt/test/app{index}"),
            },
        }))?;
    }
    store.init()?;
    fs::write(store.config_path(), profile.to_toml()?)?;
    let size = fs::metadata(store.config_path())?.len();
    let mut loads = vec![];
    let mut edits = vec![];
    for i in 0..110 {
        let start = Instant::now();
        let current = store.load()?;
        let load = start.elapsed();
        let start = Instant::now();
        let next = store.update(
            Some(current.revision),
            Change::Application(AppChange::Enable("app0", i % 2 != 0)),
        )?;
        let edit = start.elapsed();
        assert_eq!(next.revision, current.revision + 1);
        if i >= 10 {
            loads.push(load);
            edits.push(edit);
        }
    }
    loads.sort_unstable();
    edits.sort_unstable();
    println!(
        "{count} apps, {size} B, p50/p95 load {:?}/{:?}, update {:?}/{:?}",
        loads[49], loads[94], edits[49], edits[94]
    );
    Ok(())
}

fn main() -> guardian_config::Result<()> {
    let root = std::env::temp_dir().join(format!("ng-profile-bench-{}", std::process::id()));
    fs::create_dir(&root)?;
    for count in [5, 128] {
        let dir = root.join(count.to_string());
        sample(&Store::new(dir.join("config"), dir.join("state")), count)?;
    }
    fs::remove_dir_all(root)?;
    Ok(())
}
