use guardian::{
    adapters::{ModelEngine, ModelNetwork},
    domain::*,
    scenario::*,
};
use guardian_config::*;

fn add<'a>(name: &'a str, path: &str, route: &'a str) -> Change<'a> {
    Change::Application(AppChange::Add {
        name,
        route,
        selector: Selector::Linux { path: path.into() },
    })
}

fn settings() -> Config {
    Config::default()
        .changed(Change::Add("Germany"))
        .unwrap()
        .changed(Change::Add("USA"))
        .unwrap()
        .changed(add("VSCode", "/opt/test/code", "Germany"))
        .unwrap()
        .changed(add("Git", "/opt/test/git", "USA"))
        .unwrap()
}

#[test]
fn names_and_selectors_are_checked_on_input_and_reload() {
    let c = settings();
    for name in [
        "",
        " ",
        "Git ",
        "gIT",
        "bad\nname",
        "\u{202e}abc",
        &"я".repeat(129),
    ] {
        assert!(c.changed(add(name, "/other", "USA")).is_err());
    }
    for path in [
        "",
        "git",
        "~/git",
        "/",
        "/a/",
        "//git",
        "/x//git",
        "/./git",
        "/x/../git",
        "/bin/git --help",
        "/bin/x;id",
        "/bin/$X",
        "/bin/\0",
        "/bin/git\n",
        "/opt/test/git",
        &format!("/{}", "x".repeat(256)),
        &"/abc".repeat(1024),
    ] {
        assert!(
            c.changed(add("other", path, "Germany")).is_err(),
            "{path:?}"
        );
    }
    let mut duplicate = c.clone();
    duplicate.applications[1].id = c.applications[0].id;
    assert!(duplicate.validate().is_err());
    duplicate.applications[1].id = ApplicationId(0);
    assert!(duplicate.validate().is_err());
    assert!(c.changed(add("other", "/other", "France")).is_err());
    assert!(c.application_views(Some("France")).is_err());
    assert!(c
        .assignment(ApplicationId(42), ObservedAssignment::Unknown)
        .is_err());
}

#[test]
fn observed_tree_is_independent_of_saved_intent_and_of_other_instances() {
    let c = settings();
    let id = c.application("Git").unwrap().id;
    let old = ObservedAssignment::Route(2);
    let moved = c
        .changed(Change::Application(AppChange::SetRoute("Git", "Germany")))
        .unwrap();
    let first = moved.assignment(id, old).unwrap();
    assert_eq!(first.observed, old);
    assert_eq!(first.desired, DesiredAssignment::Strict(1));
    assert_eq!(first.state, ApplicationState::PendingControlledRestart);
    assert_eq!(
        moved
            .assignment(id, ObservedAssignment::Route(1))
            .unwrap()
            .state,
        ApplicationState::Matches
    );
    assert_eq!(
        moved
            .assignment(id, ObservedAssignment::Unknown)
            .unwrap()
            .state,
        ApplicationState::Unknown
    );
    for (change, expected) in [
        (
            Change::Enable("USA", false),
            DesiredAssignment::RouteDisabled(2),
        ),
        (
            Change::Application(AppChange::Enable("Git", false)),
            DesiredAssignment::RuleDisabled,
        ),
        (
            Change::Application(AppChange::Remove("Git")),
            DesiredAssignment::Removed,
        ),
    ] {
        let next = c.changed(change).unwrap();
        let view = next.assignment(id, old).unwrap();
        assert_eq!(view.desired, expected);
        assert_eq!(view.state, ApplicationState::PendingControlledRestart);
        assert_eq!(view.observed, old);
        assert_eq!(
            view.configured.is_none(),
            expected == DesiredAssignment::Removed
        );
    }
    let mut reordered = c.clone();
    reordered.applications.reverse();
    assert!(c.rule_diff(&reordered).is_empty());
    let removed = moved
        .changed(Change::Application(AppChange::Remove("VSCode")))
        .unwrap();
    let diff = c.rule_diff(&removed);
    assert_eq!(diff.len(), 2);
    assert!(diff[0].after.is_none());
    assert_eq!(diff[1].after.unwrap().rule.route_id, 1);
    assert!(removed.rule_diff(&c)[0].before.is_none());
}

#[test]
fn controlled_tree_takes_precedence_and_mandatory_conflicts_still_block() {
    let c = settings();
    let mut p = profile();
    for v in c.application_views(None).unwrap() {
        p.apps
            .push((v.application.id.core_app(), v.route.core_id().unwrap()));
    }
    let ide = c.application("VSCode").unwrap().id.core_app();
    let git = c.application("Git").unwrap().id.core_app();
    let mut model = Controller::new(p, ModelEngine::default(), ModelNetwork::default()).unwrap();
    model.register(IDE, ide, Origin::Controlled).unwrap();
    model
        .register(TERMINAL, App::Terminal, Origin::Child(IDE))
        .unwrap();
    model
        .register(IDE_GIT, git, Origin::Child(TERMINAL))
        .unwrap();
    model.register(GIT, git, Origin::Controlled).unwrap();
    model.register(pid(10), git, Origin::Controlled).unwrap();
    model
        .register(pid(11), App::Firefox, Origin::Child(IDE))
        .unwrap();
    model
        .register(pid(12), App::TreeRoot(100), Origin::Controlled)
        .unwrap();
    model.register(pid(13), git, Origin::External).unwrap();
    model
        .register(pid(14), App::Other, Origin::Controlled)
        .unwrap();
    model
        .register(pid(15), git, Origin::Child(pid(14)))
        .unwrap();
    assert!(matches!(model.decide(process(IDE_GIT)), Decision::Block(_)));
    start_ready(&mut model, A).unwrap();
    assert!(matches!(model.decide(process(GIT)), Decision::Block(_)));
    start_ready(&mut model, B).unwrap();
    assert_eq!(model.decide(process(IDE_GIT)), Decision::Via(A, Path::Tree));
    assert_eq!(model.decide(process(GIT)), Decision::Via(B, Path::Tree));
    assert_eq!(
        model.decide(process(pid(11))),
        Decision::Block(Block::Conflict)
    );
    for id in [12, 13, 15] {
        assert!(matches!(model.decide(process(pid(id))), Decision::Block(_)));
    }
    model.exit(IDE).unwrap();
    model.exit(GIT).unwrap();
    assert_eq!(model.decide(process(IDE_GIT)), Decision::Via(A, Path::Tree));
    assert_eq!(model.decide(process(pid(10))), Decision::Via(B, Path::Tree));
}
