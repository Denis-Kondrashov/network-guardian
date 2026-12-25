//! Core contracts used by the Linux manager. No guest or host changes.
use guardian::{
    adapters::Inventory,
    domain::*,
    runtime::{Clock, Coordinator, Service},
    scenario::*,
};
use std::time::{Duration, Instant};

fn exercise(test: impl FnOnce(&Service)) {
    let mut s = Service::start(
        Coordinator::deferred(profile()).unwrap(),
        Clock::Live(Instant::now()),
        |_| Box::<Inventory>::default(),
    )
    .unwrap();
    test(&s);
    s.shutdown(Duration::from_secs(2)).unwrap();
}

#[test]
fn unassigned_or_misrouted_gate_is_never_known_as_direct() {
    exercise(|s| {
        for (app, route) in [(App::Other, A), (App::Ide, B)] {
            assert_eq!(
                s.register_tree_root(IDE, app, route),
                Err(Error::UnknownOwner)
            );
            assert_eq!(
                s.decide(process(IDE)),
                Ok(Decision::Block(Block::UnknownOwner))
            );
        }
    });
}

#[test]
fn deepest_survivor_keeps_the_root_after_every_parent_exits() {
    exercise(|s| {
        s.register_tree_root(IDE, App::Ide, A).unwrap();
        let mut parent = IDE;
        for n in 10..110 {
            let id = pid(n);
            s.register(id, App::Git, Origin::Child(parent)).unwrap();
            s.exit(parent).unwrap();
            assert_eq!(s.tree_assignment(id), Ok((Group::Tree(IDE), A)));
            assert_eq!(s.tree_assignment(parent), Err(Error::UnknownOwner));
            parent = id;
        }
        s.exit(parent).unwrap();
        assert_eq!(s.tree_assignment(parent), Err(Error::UnknownOwner));
    });
}

#[test]
fn reused_pid_does_not_inherit_a_surviving_siblings_assignment() {
    exercise(|s| {
        s.register_tree_root(IDE, App::Ide, A).unwrap();
        s.register(TERMINAL, App::Git, Origin::Child(IDE)).unwrap();
        s.exit(IDE).unwrap();
        let next = ProcessId {
            launch: 101,
            generation: 2,
            ..IDE
        };
        s.register_tree_root(next, App::Firefox, B).unwrap();
        assert_eq!(s.exit(IDE), Err(Error::InvalidProcess));
        assert_eq!(s.tree_assignment(IDE), Err(Error::UnknownOwner));
        assert_eq!(s.tree_assignment(next), Ok((Group::Tree(next), B)));
        assert_eq!(s.tree_assignment(TERMINAL), Ok((Group::Tree(IDE), A)));
    });
}

#[test]
fn lost_exit_then_new_birth_cannot_authorize_either_claim() {
    exercise(|s| {
        s.register_tree_root(IDE, App::Ide, A).unwrap();
        let next = ProcessId {
            launch: 90,
            generation: 2,
            ..IDE
        };
        assert_eq!(
            s.register_tree_root(next, App::Firefox, B),
            Err(Error::Duplicate)
        );
        for id in [IDE, next] {
            assert_eq!(s.tree_assignment(id), Err(Error::UnknownOwner));
            assert_eq!(
                s.decide(process(id)),
                Ok(Decision::Block(Block::UnknownOwner))
            );
        }
        s.exit(IDE).unwrap();
        s.register_tree_root(next, App::Firefox, B).unwrap();
        assert_eq!(s.tree_assignment(next), Ok((Group::Tree(next), B)));
    });
}

#[test]
fn conflicting_child_does_not_change_neighbors_on_either_route() {
    exercise(|s| {
        s.register_tree_root(IDE, App::Ide, A).unwrap();
        s.register_tree_root(CHROME, App::Chrome, A).unwrap();
        s.register_tree_root(FIREFOX, App::Firefox, B).unwrap();
        s.register(TERMINAL, App::Firefox, Origin::Child(IDE))
            .unwrap();
        assert_eq!(s.tree_assignment(TERMINAL), Err(Error::UnknownOwner));
        assert_eq!(
            s.decide(process(TERMINAL)),
            Ok(Decision::Block(Block::Conflict))
        );
        s.exit(IDE).unwrap();
        assert_eq!(s.tree_assignment(CHROME), Ok((Group::Tree(CHROME), A)));
        assert_eq!(s.tree_assignment(FIREFOX), Ok((Group::Tree(FIREFOX), B)));
    });
}

fn plan(service: &mut Service, route: Option<RouteId>) {
    let mut apps = std::collections::BTreeMap::from([(App::TreeRoot(2), B)]);
    if let Some(id) = route {
        apps.insert(App::TreeRoot(1), id);
    }
    service
        .configure_trees([A, B].into(), apps, |_| Box::<Inventory>::default())
        .unwrap();
}

#[test]
fn tree_service_keeps_multiple_launches_pinned_across_edits_and_root_exit() {
    let mut service = Service::trees().unwrap();
    let editor = App::TreeRoot(1);
    let child = App::TreeRoot(2);
    plan(&mut service, Some(A));
    for id in [IDE, CHROME] {
        service.register_tree_root(id, editor, A).unwrap();
    }
    service.register_tree_root(FIREFOX, child, B).unwrap();
    service
        .register(TERMINAL, editor, Origin::Child(IDE))
        .unwrap();
    assert_eq!(
        service.tree_member(TERMINAL),
        Ok((editor, Group::Tree(IDE), A))
    );
    service.exec_tree_child(TERMINAL, child).unwrap();
    assert_eq!(
        service.tree_member(TERMINAL),
        Ok((child, Group::Tree(IDE), A))
    );
    assert_eq!(
        service.exec_tree_child(IDE, child),
        Err(Error::InvalidProcess)
    );
    service.exit(IDE).unwrap();
    plan(&mut service, Some(B));
    assert_eq!(
        service.register_tree_root(GIT, editor, A),
        Err(Error::UnknownOwner)
    );
    service.register_tree_root(GIT, editor, B).unwrap();
    plan(&mut service, None);
    service
        .register(IDE_GIT, child, Origin::Child(TERMINAL))
        .unwrap();
    assert_eq!(
        service.register_tree_root(pid(20), editor, A),
        Err(Error::UnknownOwner)
    );
    for (id, root, route) in [
        (TERMINAL, IDE, A),
        (IDE_GIT, IDE, A),
        (CHROME, CHROME, A),
        (FIREFOX, FIREFOX, B),
        (GIT, GIT, B),
    ] {
        assert_eq!(service.tree_assignment(id), Ok((Group::Tree(root), route)));
        assert!(matches!(
            service.decide(process(id)),
            Ok(Decision::Block(_))
        ));
    }
    assert_eq!(service.executors(), 2);
    let client = service.client();
    service.shutdown(Duration::from_secs(1)).unwrap();
    assert_eq!(client.tree_assignment(GIT), Err(Error::Executor));
}

#[test]
fn tree_service_cannot_grant_or_reconfigure_a_transport() {
    use guardian::runtime::Action;
    let mut service = Service::trees().unwrap();
    plan(&mut service, Some(A));
    service
        .register_tree_root(IDE, App::TreeRoot(1), A)
        .unwrap();
    for action in [
        Action::Connect(A),
        Action::AllowDirect(A, Group::Tree(IDE), 10),
    ] {
        assert_eq!(
            service.command(1, service.version().unwrap(), action),
            Err(Error::Unsupported)
        );
    }
    assert_eq!(
        service.configure_trees(
            [A].into(),
            [(App::TreeRoot(1), B)].into(),
            |_| unreachable!()
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(
        service.register(CHROME, App::Other, Origin::Controlled),
        Err(Error::Unsupported)
    );
    let mut normal = Service::start(
        Coordinator::deferred(profile()).unwrap(),
        Clock::Live(Instant::now()),
        |_| Box::<Inventory>::default(),
    )
    .unwrap();
    assert_eq!(
        normal.configure_trees(
            [A].into(),
            [(App::TreeRoot(1), A)].into(),
            |_| unreachable!()
        ),
        Err(Error::Unsupported)
    );
}

#[test]
fn tree_plan_adds_a_new_route_without_replacing_sibling_or_history() {
    let mut service = Service::trees().unwrap();
    plan(&mut service, Some(A));
    let first = service.state(A).unwrap().instance;
    service
        .register_tree_root(IDE, App::TreeRoot(1), A)
        .unwrap();
    service
        .configure_trees([C].into(), [(App::TreeRoot(1), C)].into(), |_| {
            Box::<Inventory>::default()
        })
        .unwrap();
    assert_eq!(first, service.state(A).unwrap().instance);
    assert_eq!(service.tree_assignment(IDE), Ok((Group::Tree(IDE), A)));
    service.exit(IDE).unwrap();
    let next = ProcessId {
        launch: 101,
        generation: 2,
        ..IDE
    };
    service
        .register_tree_root(next, App::TreeRoot(1), C)
        .unwrap();
    assert!(service.exit(IDE).is_err());
    assert_eq!(service.tree_assignment(next), Ok((Group::Tree(next), C)));
    assert_eq!(service.executors(), 3);
}
