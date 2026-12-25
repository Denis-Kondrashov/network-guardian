use super::*;
use crate::{guard_backend::Readback, Outcome, ResourceId};
use guardian::{
    domain::Operation,
    guard::{Binding, GuardEvidence, GuardState},
    runtime::{Coordinator, GuardStatus},
    scenario::*,
};
use guardian_config::{AppChange, ApplicationState, Change};

pub(super) fn fixture() -> (Config, Entry) {
    let c = Config::default()
        .changed(Change::Add("one"))
        .unwrap()
        .changed(Change::Add("two"))
        .unwrap()
        .changed(Change::Application(AppChange::Add {
            name: "Editor",
            route: "one",
            selector: Selector::Linux {
                path: "/test".into(),
            },
        }))
        .unwrap();
    let mut instance = Coordinator::deferred(profile())
        .unwrap()
        .state(A)
        .unwrap()
        .instance;
    let key = LaunchId {
        serial: 1,
        root: IDE,
        reservation: instance,
    };
    instance.generation = 1;
    let binding = Binding {
        group: Group::Tree(IDE),
        generation: 1,
    };
    let work = Work {
        binding: Some(binding),
        instance,
        operation: Operation::Inspect,
        target: None,
        lease: None,
        sequence: 2,
        revision: 4,
        deadline: 10,
    };
    let snapshot = GroupSnapshot {
        phase: GroupPhase::Running,
        binding,
        instance,
        cgroup: (1, 2),
        network: Some((3, 4)),
        work: Some(work),
        started: Some(true),
        root_exit: None,
        members: Some(vec![(IDE, (5, 6))]),
        guard_debt: false,
        cleanup_requested: false,
    };
    let report = Report {
        work,
        id: ResourceId(1),
        observed: Readback {
            verified_owner: true,
            identity: snapshot.network,
            named: Some(true),
            policy: Some(true),
            loopback_only: Some(true),
            ..Default::default()
        },
        failure: None,
        status: Some(GuardStatus {
            operation: work.operation,
            work: Some(work),
            evidence: GuardEvidence::policy(binding, GuardState::Confirmed),
            debt: false,
            error: None,
        }),
        outcome: Outcome::Matches,
        debt: false,
    };
    let entry = Entry {
        key,
        application: c.applications[0].clone(),
        route: c.routes[0].clone(),
        revision: c.revision,
        live: None,
        path: GuardedLocalPath::default(),
        snapshot,
        parents: BTreeMap::new(),
        report: Some(report),
        error: None,
    };
    (c, entry)
}

#[test]
fn saved_edits_never_relabel_the_old_observation() {
    let (mut config, entry) = fixture();
    assert_eq!(
        entry.view(&config).assignment.state,
        ApplicationState::Matches
    );
    for update in [
        AppChange::SetRoute("Editor", "two"),
        AppChange::Enable("Editor", false),
        AppChange::Remove("Editor"),
    ] {
        config = config.changed(Change::Application(update)).unwrap();
        let g = entry.view(&config);
        assert_eq!(g.assignment.observed, ObservedAssignment::Route(1));
        assert_eq!(
            g.assignment.state,
            ApplicationState::PendingControlledRestart
        );
        assert_eq!(g.id, entry.key);
    }
    let g = entry.view(&config);
    assert_eq!(g.assignment.configured, None);
    assert_eq!(g.name, "Editor");
    assert_eq!(g.launch_route_name, "one");
}

#[test]
fn late_or_misattributed_reports_are_unknown() {
    let (_, mut entry) = fixture();
    let (_, other) = fixture();
    assert!(!attributed(
        other.key,
        &entry.snapshot,
        entry.report.as_ref().unwrap()
    ));
    for mut report in [entry.report.clone().unwrap(), other.report.unwrap()] {
        report.work.sequence += 1;
        assert!(!attributed(entry.key, &entry.snapshot, &report));
    }
    let mut next = entry.key;
    next.serial += 1;
    assert!(!attributed(
        next,
        &entry.snapshot,
        entry.report.as_ref().unwrap()
    ));
    entry.report.as_mut().unwrap().observed.identity = Some((3, 42));
    assert_eq!(entry.observed(), ObservedAssignment::Unknown);
    entry.report = None;
    assert_eq!(entry.observed(), ObservedAssignment::Unknown);
}

#[test]
fn incomplete_membership_and_cleanup_debt_are_not_success() {
    let (config, mut entry) = fixture();
    entry.snapshot.members = None;
    assert_eq!(entry.observed(), ObservedAssignment::Unknown);
    entry.snapshot.members = Some(vec![]);
    entry.snapshot.phase = GroupPhase::Cleaned;
    entry.snapshot.guard_debt = true;
    entry.report = None;
    let g = entry.view(&config);
    assert!(g.cleanup_pending);
    assert_eq!(g.guard, GuardState::Unknown);
    assert_eq!(g.assignment.observed, ObservedAssignment::Unknown);
}
