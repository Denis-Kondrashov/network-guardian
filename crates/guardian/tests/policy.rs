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
