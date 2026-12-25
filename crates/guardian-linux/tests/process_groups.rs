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
