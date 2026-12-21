use guardian::{domain::*, scenario::*};

#[test]
fn tree_precedes_sites_and_domains_match_whole_labels() {
    let c = ready_controller();
    for name in ["example.test", "a.b.Example.TEST."] {
        let site = Destination::Confirmed(name);
        assert_eq!(c.decide(flow(CHROME, site)), Decision::Via(A, Path::Tree));
        assert_eq!(c.decide(flow(GIT, site)), Decision::Via(B, Path::Site));
    }
    for name in ["notexample.test", "example.test.other"] {
        assert_eq!(
            c.decide(flow(GIT, Destination::Confirmed(name))),
            Decision::Direct(Direct::Unbound)
        );
    }
    for target in [
        Destination::Ambiguous,
        Destination::Confirmed("a..example.test"),
        Destination::Confirmed(""),
    ] {
        assert_eq!(
            c.decide(flow(GIT, target)),
            Decision::Block(Block::UncertainDestination)
        );
    }
}

#[test]
fn unknown_owner_and_explicit_denial_fail_closed() {
    let c = ready_controller();
    assert_eq!(
        c.decide(request(Owner::Unknown)),
        Decision::Block(Block::UnknownOwner)
    );
    for owner in [
        Owner::Docker,
        Owner::Process(CHROME),
        Owner::Process(GIT),
        Owner::Unknown,
    ] {
        assert_eq!(
            c.decide(Flow {
                denied: true,
                ..request(owner)
            }),
            Decision::Block(Block::Denied)
        );
    }
}

#[test]
fn descendants_keep_their_root_after_exit_and_pid_reuse() {
    let mut c = ready_controller();
    let python = pid(10);
    let child = pid(11);
    c.register(python, App::Python, Origin::Child(TERMINAL))
        .unwrap();
    c.register(child, App::Git, Origin::Child(python)).unwrap();
    c.exit(IDE).unwrap();
    c.exit(python).unwrap();
    let new = ProcessId {
        generation: IDE.generation + 1,
        ..IDE
    };
    c.register(new, App::Git, Origin::External).unwrap();
    for key in [IDE_GIT, child, TERMINAL] {
        assert_eq!(c.decide(process(key)), Decision::Via(A, Path::Tree));
    }
    for key in [new, GIT] {
        assert_eq!(c.decide(process(key)), Decision::Direct(Direct::Unbound));
    }
    assert_eq!(c.decide(process(IDE)), Decision::Block(Block::UnknownOwner));
    assert!(c.register(IDE, App::Ide, Origin::Controlled).is_err());
    assert!(c.register(pid(13), App::Git, Origin::Child(IDE)).is_err());
}

#[test]
fn bypass_reuse_and_conflicting_launches_are_checked() {
    let mut c = ready_controller();
    let outside = pid(20);
    c.register(outside, App::Chrome, Origin::External).unwrap();
    c.register(pid(21), App::Git, Origin::Child(outside))
        .unwrap();
    c.register(pid(22), App::Firefox, Origin::Child(IDE))
        .unwrap();
    for id in [outside, pid(21)] {
        assert_eq!(c.decide(process(id)), Decision::Block(Block::Uncontrolled));
    }
    assert_eq!(c.decide(process(pid(22))), Decision::Block(Block::Conflict));
    for (id, expected) in [
        (CHROME, Decision::Via(A, Path::Tree)),
        (outside, Decision::Block(Block::Uncontrolled)),
    ] {
        assert_eq!(c.decide(request(Owner::Reuse(id, App::Chrome))), expected);
    }
    assert_eq!(
        c.decide(request(Owner::Reuse(GIT, App::Chrome))),
        Decision::Block(Block::UnknownOwner)
    );
}

fn ready_controller() -> Controller {
    let mut c = setup().unwrap();
    for id in [A, B, C] {
        start_ready(&mut c, id).unwrap();
    }
    c
}

#[test]
fn ip_literals_and_conflicting_domains_do_not_prove_a_site() {
    let mut c = ready_controller();
    let mut p = profile();
    p.sites.push(("sub.example.test".into(), A));
    issue(&mut c, guardian::runtime::Action::Replace(p)).unwrap();
    assert_eq!(
        c.decide(flow(GIT, Destination::Confirmed("sub.example.test"))),
        Decision::Block(Block::Conflict)
    );
    for literal in ["192.0.2.2", "192.0.2.2.", "2001:db8::1"] {
        assert_eq!(
            c.decide(flow(GIT, Destination::Confirmed(literal))),
            Decision::Block(Block::UncertainDestination)
        );
    }
}

#[test]
fn malformed_and_duplicate_profile_entries_are_rejected() {
    let mut p = profile();
    p.routes[0].hops.clear();
    assert_eq!(p.validate(), Err(Error::EmptyProfile));
    p.routes[0].hops.push(ServerId(77));
    assert_eq!(p.validate(), Err(Error::UnknownServer));
    let mut p = profile();
    p.sites.push(("EXAMPLE.TEST.".into(), A));
    assert_eq!(p.validate(), Err(Error::Duplicate));
    p.sites[1].0 = "untrusted..example.test".into();
    assert_eq!(p.validate(), Err(Error::InvalidDomain));
    let mut p = profile();
    p.servers.push(p.servers[0]);
    assert_eq!(p.validate(), Err(Error::Duplicate));
}

#[test]
fn unsupported_name_encodings_cannot_prove_an_unbound_destination() {
    let c = ready_controller();
    for name in [
        "0x7f000001",
        "127.0x1",
        "0Xc0.0x00.0x02.0x02.",
        "xn--e1afmkfd.test",
        "XN--a.test",
        "пример.test",
        "test..",
        "::1",
        "a_b.test",
        &"a".repeat(64),
        &"x.".repeat(128),
    ] {
        assert_eq!(
            c.decide(flow(GIT, Destination::Confirmed(name))),
            Decision::Block(Block::UncertainDestination),
            "{name}"
        );
        let mut p = profile();
        p.sites.push((name.into(), A));
        assert_eq!(p.validate(), Err(Error::InvalidDomain), "{name}");
    }
}

#[test]
fn stale_pid_snapshots_cannot_reregister_as_unbound() {
    for generation in [1, 3] {
        let mut c = ready_controller();
        let current = ProcessId {
            generation: 3,
            ..pid(80)
        };
        c.register(current, App::Chrome, Origin::Controlled)
            .unwrap();
        c.exit(current).unwrap();
        let stale = ProcessId {
            generation,
            launch: 70,
            ..current
        };
        let result = c.register(stale, App::Git, Origin::External);
        assert_eq!(
            c.decide(process(stale)),
            Decision::Block(Block::UnknownOwner)
        );
        assert!(result.is_err());
    }
}

#[test]
fn invalid_edges_and_cycles_cannot_build_a_tree() {
    let mut c = ready_controller();
    let id = pid(21);
    for bad in [
        pid(0),
        ProcessId {
            generation: 0,
            ..id
        },
        ProcessId { launch: 0, ..id },
    ] {
        assert_eq!(
            c.register(bad, App::Git, Origin::Controlled),
            Err(Error::InvalidProcess)
        );
    }
    for parent in [id, pid(22)] {
        assert_eq!(
            c.register(id, App::Git, Origin::Child(parent)),
            Err(Error::InvalidProcess)
        );
        assert_eq!(c.decide(process(id)), Decision::Block(Block::UnknownOwner));
    }
    c.register(id, App::Chrome, Origin::Controlled).unwrap();
    c.register(pid(22), App::Node, Origin::Child(id)).unwrap();
    assert_eq!(
        c.register(id, App::Git, Origin::Child(pid(22))),
        Err(Error::Duplicate)
    );
    assert_eq!(
        c.register(
            ProcessId {
                generation: 2,
                ..id
            },
            App::Git,
            Origin::External
        ),
        Err(Error::Duplicate)
    );
    assert_eq!(c.decide(process(pid(22))), Decision::Via(A, Path::Tree));
    c.exit(id).unwrap();
    assert_eq!(c.exit(id), Err(Error::InvalidProcess));
    assert_eq!(
        c.decide(request(Owner::Reuse(id, App::Chrome))),
        Decision::Block(Block::UnknownOwner)
    );
}

#[test]
fn ten_thousand_descendants_follow_policy_even_after_ancestor_exit() {
    use guardian::runtime::Action;
    let mut c = ready_controller();
    let mut parent = TERMINAL;
    for n in 0..10000 {
        let app = [App::Git, App::Python, App::Node][n % 3];
        let child = pid(100 + n as u32);
        c.register(child, app, Origin::Child(parent)).unwrap();
        parent = child;
    }
    c.exit(TERMINAL).unwrap();
    c.exit(IDE).unwrap();
    assert_eq!(
        c.decide(request(Owner::Reuse(parent, App::Git))),
        Decision::Via(A, Path::Tree)
    );
    let mut changed = profile();
    changed.apps.push((App::Node, B));
    issue(&mut c, Action::Replace(changed)).unwrap();
    assert_eq!(c.decide(process(parent)), Decision::Block(Block::Conflict));
    issue(&mut c, Action::Replace(profile())).unwrap();
    assert_eq!(c.decide(process(parent)), Decision::Via(A, Path::Tree));
}

#[test]
fn browser_children_and_same_route_suffixes_keep_their_bindings() {
    let mut c = ready_controller();
    for (root, child, route) in [(CHROME, pid(70), A), (FIREFOX, pid(71), B)] {
        c.register(child, App::Other, Origin::Child(root)).unwrap();
        assert_eq!(
            c.decide(flow(child, Destination::Ambiguous)),
            Decision::Via(route, Path::Tree)
        );
    }
    let mut p = profile();
    p.sites.push(("SUB.example.test.".into(), B));
    issue(&mut c, guardian::runtime::Action::Replace(p)).unwrap();
    assert_eq!(
        c.decide(flow(GIT, Destination::Confirmed("host.sub.example.test"))),
        Decision::Via(B, Path::Site)
    );
    let longest = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(61)
    );
    assert_eq!(
        c.decide(flow(GIT, Destination::Confirmed(&longest))),
        Decision::Direct(Direct::Unbound)
    );
    assert_eq!(
        c.decide(flow(GIT, Destination::Confirmed(&(longest + "a")))),
        Decision::Block(Block::UncertainDestination)
    );
}

#[test]
fn missed_exit_and_reordered_exit_cannot_resurrect_unbound_git() {
    let mut c = ready_controller();
    let fresh = ProcessId {
        generation: 2,
        launch: 90,
        ..GIT
    };
    assert_eq!(
        c.register(fresh, App::Chrome, Origin::Controlled),
        Err(Error::Duplicate)
    );
    assert_eq!(c.decide(process(GIT)), Decision::Block(Block::UnknownOwner));
    assert_eq!(
        c.decide(process(fresh)),
        Decision::Block(Block::UnknownOwner)
    );
    c.exit(GIT).unwrap();
    c.register(fresh, App::Chrome, Origin::Controlled).unwrap();
    assert!(c.exit(GIT).is_err());
    assert_eq!(c.decide(process(fresh)), Decision::Via(A, Path::Tree));
    let lost = pid(81);
    assert!(c.exit(lost).is_err());
    assert!(c.register(lost, App::Git, Origin::External).is_err());
    assert_eq!(
        c.decide(process(lost)),
        Decision::Block(Block::UnknownOwner)
    );
}

#[test]
fn suffix_index_agrees_with_linear_reference() {
    for mask in 0..32 {
        let names = [
            "test",
            "example.test",
            "sub.example.test",
            "other.test",
            "notexample.test",
        ];
        let mut p = profile();
        p.sites = names
            .iter()
            .enumerate()
            .map(|(i, s)| (s.to_string(), if mask & (1 << i) == 0 { A } else { B }))
            .collect();
        let mut c = ready_controller();
        issue(&mut c, guardian::runtime::Action::Replace(p.clone())).unwrap();
        for input in names.into_iter().chain([
            "HOST.sub.example.test.",
            "a.notexample.test",
            "another.test",
            "example.tests",
            "elsewhere",
        ]) {
            let normal = input.trim_end_matches('.').to_ascii_lowercase();
            let hits: std::collections::BTreeSet<_> = p
                .sites
                .iter()
                .filter(|(s, _)| normal == *s || normal.ends_with(&format!(".{s}")))
                .map(|(_, id)| *id)
                .collect();
            let expected = match hits.len() {
                0 => Decision::Direct(Direct::Unbound),
                1 => Decision::Via(*hits.first().unwrap(), Path::Site),
                _ => Decision::Block(Block::Conflict),
            };
            assert_eq!(
                c.decide(flow(GIT, Destination::Confirmed(input))),
                expected,
                "{mask} {input}"
            );
        }
    }
}

#[test]
fn exit_before_start_records_the_generation_even_with_a_live_predecessor() {
    let mut c = ready_controller();
    let future = ProcessId {
        generation: 3,
        ..GIT
    };
    assert!(c.exit(future).is_err());
    assert!(matches!(c.decide(process(GIT)), Decision::Block(_)));
    c.exit(GIT).unwrap();
    assert!(c.register(future, App::Git, Origin::External).is_err());
    let unrelated = pid(150);
    assert!(c.exit(unrelated).is_err());
    assert!(c.register(unrelated, App::Git, Origin::External).is_err());
    let new = ProcessId {
        generation: 4,
        ..GIT
    };
    c.register(new, App::Git, Origin::External).unwrap();
    assert_eq!(c.decide(process(new)), Decision::Direct(Direct::Unbound));
}

#[test]
fn pid_history_has_a_fail_closed_limit_with_reuse_for_known_slots() {
    let mut c = ready_controller();
    for n in 7..=65_536 {
        c.register(pid(n), App::Git, Origin::External).unwrap();
        c.exit(pid(n)).unwrap();
    }
    assert_eq!(
        c.register(pid(65_537), App::Git, Origin::External),
        Err(Error::HistoryFull)
    );
    assert!(c.register(pid(7), App::Git, Origin::External).is_err());
    assert_eq!(
        c.decide(process(pid(65_537))),
        Decision::Block(Block::UnknownOwner)
    );
    let fresh = ProcessId {
        generation: 2,
        ..pid(7)
    };
    c.register(fresh, App::Git, Origin::External).unwrap();
    assert_eq!(c.decide(process(fresh)), Decision::Direct(Direct::Unbound));
}

#[test]
fn unique_custom_names_fit_a_deep_chain_after_ancestor_exit_and_rule_changes() {
    let mut c = ready_controller();
    let mut parent = IDE;
    for i in 0..10000 {
        let child = pid(100 + i);
        c.register(child, App::Custom(i), Origin::Child(parent))
            .unwrap();
        parent = child;
    }
    c.exit(IDE).unwrap();
    let mut p = profile();
    p.apps.push((App::Custom(111), B));
    issue(&mut c, guardian::runtime::Action::Replace(p)).unwrap();
    assert_eq!(c.decide(process(parent)), Decision::Block(Block::Conflict));
    assert_eq!(c.decide(process(pid(110))), Decision::Via(A, Path::Tree));
    issue(&mut c, guardian::runtime::Action::Replace(profile())).unwrap();
    assert_eq!(c.decide(process(parent)), Decision::Via(A, Path::Tree));
}

#[test]
fn conflicting_identity_quarantines_only_the_disputed_generation() {
    for case in 0..4 {
        let mut c = ready_controller();
        let other = ProcessId { launch: 900, ..GIT };
        let conflict = match case {
            0 => c.register(other, App::Chrome, Origin::Controlled),
            1 => c.exit(other),
            2 => c.register(GIT, App::Chrome, Origin::External),
            _ => c.register(GIT, App::Git, Origin::Child(IDE)),
        };
        assert!(conflict.is_err());
        assert_eq!(
            c.decide(process(GIT)),
            Decision::Block(Block::UnknownOwner),
            "case {case}"
        );
        assert_eq!(
            c.decide(process(other)),
            Decision::Block(Block::UnknownOwner)
        );
        assert!(c.register(pid(300), App::Git, Origin::Child(GIT)).is_err());
        assert_eq!(c.decide(process(IDE_GIT)), Decision::Via(A, Path::Tree));
        c.exit(GIT).unwrap();
        let fresh = ProcessId {
            generation: 2,
            ..GIT
        };
        c.register(fresh, App::Git, Origin::External).unwrap();
        assert!(c.exit(other).is_err());
        assert!(c.register(fresh, App::Git, Origin::External).is_err());
        assert_eq!(c.decide(process(fresh)), Decision::Direct(Direct::Unbound));
    }
}
