use guardian::{adapters::*, domain::*, runtime::*, scenario::*};

fn online() -> Controller {
    let mut c = setup().unwrap();
    for id in [A, B, C] {
        start_ready(&mut c, id).unwrap();
    }
    c
}

fn blocked(c: &Controller, id: ProcessId) {
    assert!(matches!(c.decide(process(id)), Decision::Block(_)));
}

#[test]
fn every_required_confirmation_gates_admission() {
    for evidence in [
        Probe {
            protection: Protection::Unknown,
            ..healthy(A)
        },
        Probe {
            protection: Protection::Broken,
            ..healthy(A)
        },
        Probe {
            engine: false,
            ..healthy(A)
        },
        Probe {
            tun: false,
            ..healthy(A)
        },
        Probe {
            dns: false,
            ..healthy(A)
        },
        Probe {
            exit: None,
            ..healthy(A)
        },
        healthy(B),
    ] {
        let mut c = setup().unwrap();
        blocked(&c, CHROME);
        issue(&mut c, Action::Connect(A)).unwrap();
        blocked(&c, CHROME);
        let token = c.begin_probe(A).unwrap();
        blocked(&c, CHROME);
        c.finish_probe(token, evidence).unwrap();
        blocked(&c, CHROME);
        if evidence == healthy(B) {
            assert_eq!(c.state(A).unwrap().recovery, Recovery::NeedsConfig);
        }
    }
    assert_eq!(
        online().decide(process(CHROME)),
        Decision::Via(A, Path::Tree)
    );
}

#[test]
fn silent_outage_only_loses_delivery_then_blocks_both_groups() {
    let mut c = online();
    let before = *c.state(A).unwrap();
    let other = *c.state(B).unwrap();
    assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
    assert!(!delivery(c.decide(process(CHROME)), Some(A)));
    let probe = c.begin_probe(A).unwrap();
    c.finish_probe(
        probe,
        Probe {
            exit: None,
            ..healthy(A)
        },
    )
    .unwrap();
    for app in [CHROME, IDE_GIT] {
        blocked(&c, app);
    }
    assert_eq!(c.decide(process(FIREFOX)), Decision::Via(B, Path::Tree));
    assert_eq!(
        c.decide(request(Owner::Docker)),
        Decision::Via(C, Path::Docker)
    );
    retry_due(&mut c, A).unwrap();
    confirm(&mut c, A).unwrap();
    assert_eq!(c.state(A).unwrap().resources, before.resources);
    assert_eq!(c.state(A).unwrap().instance, before.instance);
    assert_eq!(*c.state(B).unwrap(), other);
}

#[test]
fn docker_daemon_is_independent_of_ide_client() {
    let mut c = online();
    let client = pid(44);
    c.register(client, App::DockerCli, Origin::Child(TERMINAL))
        .unwrap();
    assert_eq!(c.decide(process(client)), Decision::Via(A, Path::Tree));
    assert_eq!(
        c.decide(request(Owner::Docker)),
        Decision::Via(C, Path::Docker)
    );
    let before = [*c.state(A).unwrap(), *c.state(B).unwrap()];
    c.fault(c.state(C).unwrap().instance, Fault::Engine)
        .unwrap();
    assert!(matches!(
        c.decide(request(Owner::Docker)),
        Decision::Block(_)
    ));
    retry_due(&mut c, C).unwrap();
    confirm(&mut c, C).unwrap();
    assert_eq!([*c.state(A).unwrap(), *c.state(B).unwrap()], before);
}

#[test]
fn failures_repair_only_the_lost_resource() {
    for fault in [
        Fault::Engine,
        Fault::Tun,
        Fault::Dns,
        Fault::Protection,
        Fault::Offline,
        Fault::Path,
    ] {
        let mut c = online();
        let before = *c.state(A).unwrap();
        let b = *c.state(B).unwrap();
        c.fault(before.instance, fault).unwrap();
        blocked(&c, CHROME);
        let s = c.state(A).unwrap();
        if fault == Fault::Protection {
            assert_eq!(s.protection, Protection::Broken);
        }
        retry_due(&mut c, A).unwrap();
        blocked(&c, CHROME);
        confirm(&mut c, A).unwrap();
        let after = c.state(A).unwrap();
        assert_eq!(
            after.resources.starts,
            before.resources.starts + u64::from(fault == Fault::Engine)
        );
        assert_eq!(
            after.resources.tuns,
            before.resources.tuns + u64::from(fault == Fault::Tun)
        );
        assert_eq!(
            after.resources.dns,
            before.resources.dns + u64::from(fault == Fault::Dns)
        );
        assert_eq!(
            after.instance != before.instance,
            matches!(fault, Fault::Engine | Fault::Tun | Fault::Dns)
        );
        assert_eq!(*c.state(B).unwrap(), b);
        assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
    }
}

#[test]
fn backoff_caps_resets_and_coalesces_faults() {
    let mut c = online();
    let instance = c.state(A).unwrap().instance;
    for delay in [1, 2, 5, 10, 30, 60, 60, 60] {
        c.fault(instance, Fault::Path).unwrap();
        let timer = c.timer(A).unwrap();
        c.fault(instance, Fault::Path).unwrap();
        assert_eq!(timer, c.timer(A).unwrap());
        assert_eq!(timer.due, c.now() + delay);
        assert_eq!(c.retry(timer), Err(Error::WrongState));
        c.advance(timer.due).unwrap();
        c.retry(timer).unwrap();
        assert_eq!(c.retry(timer), Err(Error::StaleEvent));
        assert_eq!(c.state(A).unwrap().resources.starts, 1);
    }
    confirm(&mut c, A).unwrap();
    c.fault(instance, Fault::Path).unwrap();
    assert_eq!(c.timer(A).unwrap().due, c.now() + 1);
}

#[test]
fn late_probes_timers_and_instances_cannot_revive_a_route() {
    let mut c = online();
    let old = c.state(A).unwrap().instance;
    let probe = c.begin_probe(A).unwrap();
    assert_eq!(c.begin_probe(A), Err(Error::WrongState));
    c.fault(old, Fault::Engine).unwrap();
    let timer = c.timer(A).unwrap();
    retry_due(&mut c, A).unwrap();
    let fresh = c.begin_probe(A).unwrap();
    assert_eq!(c.finish_probe(probe, healthy(A)), Err(Error::StaleEvent));
    assert_eq!(c.retry(timer), Err(Error::StaleEvent));
    for fault in [Fault::Tun, Fault::Dns, Fault::Engine] {
        assert_eq!(c.fault(old, fault), Err(Error::StaleEvent));
    }
    blocked(&c, CHROME);
    c.finish_probe(fresh, healthy(A)).unwrap();
    assert_eq!(c.finish_probe(fresh, healthy(A)), Err(Error::StaleEvent));
    let old_probe = c.begin_probe(A).unwrap();
    let expires = c.now() + FRESHNESS;
    c.advance(expires - 1).unwrap();
    assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
    c.advance(expires).unwrap();
    assert_eq!(
        c.finish_probe(old_probe, healthy(A)),
        Err(Error::StaleEvent)
    );
    blocked(&c, CHROME);
    assert_eq!(c.advance(0), Err(Error::Clock));
    retry_due(&mut c, A).unwrap();
    confirm(&mut c, A).unwrap();
    c.advance(c.now() + FRESHNESS).unwrap();
    blocked(&c, CHROME);
}

#[test]
fn manual_stop_cancels_recovery_and_stale_commands() {
    let mut c = online();
    let old = c.state(A).unwrap().instance;
    c.fault(old, Fault::Tun).unwrap();
    let timer = c.timer(A).unwrap();
    let version = c.version();
    c.command(50, version, Action::Stop(A)).unwrap();
    c.advance(timer.due).unwrap();
    assert_eq!(c.retry(timer), Err(Error::StaleEvent));
    assert_eq!(
        c.command(51, version, Action::Connect(A)),
        Err(Error::StaleVersion)
    );
    blocked(&c, CHROME);
    let version = c.version();
    c.command(52, version, Action::Connect(A)).unwrap();
    assert_eq!(
        c.command(52, version, Action::Connect(A)),
        Err(Error::Replay)
    );
    confirm(&mut c, A).unwrap();
    assert_eq!(c.state(A).unwrap().resources.starts, 2);
}

#[test]
fn only_explicit_scoped_consent_expires_and_cannot_be_replayed() {
    let mut c = online();
    let state = *c.state(A).unwrap();
    for event in [
        Dismissal::WindowClosed,
        Dismissal::Cancel,
        Dismissal::Timeout,
        Dismissal::Failure,
    ] {
        issue(&mut c, Action::Dismiss(event)).unwrap();
        assert_eq!(*c.state(A).unwrap(), state);
    }
    for group in [Group::Tree(FIREFOX), Group::Tree(GIT), Group::Docker] {
        assert_eq!(
            issue(&mut c, Action::AllowDirect(A, group, 10)),
            Err(Error::InvalidGrant)
        );
    }
    let allow = Action::AllowDirect(A, Group::Tree(IDE), 10);
    c.command(100, c.version(), allow.clone()).unwrap();
    for id in [IDE, IDE_GIT] {
        assert_eq!(c.decide(process(id)), Decision::Direct(Direct::Temporary));
    }
    blocked(&c, CHROME);
    assert_eq!(
        c.decide(Flow {
            denied: true,
            ..process(IDE)
        }),
        Decision::Block(Block::Denied)
    );
    assert_eq!(c.decide(process(FIREFOX)), Decision::Via(B, Path::Tree));
    c.advance(10).unwrap();
    blocked(&c, IDE);
    assert_eq!(c.state(A).unwrap().intent, Intent::Stopped);
    assert_eq!(c.state(A).unwrap().resources.direct_closures, 1);
    assert_eq!(c.command(100, c.version(), allow), Err(Error::Replay));
    assert_eq!(c.begin_probe(A), Err(Error::WrongState));
    start_ready(&mut c, A).unwrap();
    assert_eq!(c.decide(process(IDE)), Decision::Via(A, Path::Tree));
}

#[test]
fn controller_restart_revokes_grants_and_requires_new_evidence() {
    let mut c = online();
    issue(&mut c, Action::AllowDirect(A, Group::Tree(CHROME), 9)).unwrap();
    let probe = c.begin_probe(B).unwrap();
    c.restart().unwrap();
    blocked(&c, CHROME);
    blocked(&c, FIREFOX);
    assert_eq!(c.finish_probe(probe, healthy(B)), Err(Error::StaleEvent));
    confirm(&mut c, B).unwrap();
    assert_eq!(c.state(B).unwrap().resources.starts, 1);
}

#[test]
fn rejected_profiles_preserve_last_good_policy() {
    let mut c = online();
    let mut bad = profile();
    bad.servers.clear();
    let mut duplicate = profile();
    duplicate.routes.push(duplicate.routes[0].clone());
    let mut missing = profile();
    missing.apps[0].1 = RouteId('Z');
    let mut cascade = profile();
    cascade.routes[0].hops.push(ServerId(2));
    for (candidate, err) in [
        (bad, Error::EmptyProfile),
        (duplicate, Error::Duplicate),
        (missing, Error::UnknownRoute),
        (cascade, Error::UnsupportedChain),
    ] {
        assert_eq!(issue(&mut c, Action::Replace(candidate)), Err(err));
        assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
    }
    let mut changed = profile();
    changed.apps[0].1 = B;
    let version = c.version();
    issue(&mut c, Action::Replace(changed)).unwrap();
    assert_eq!(
        c.command(200, version, Action::Replace(profile())),
        Err(Error::StaleVersion)
    );
    assert_eq!(c.decide(process(CHROME)), Decision::Via(B, Path::Tree));
    assert_eq!(c.begin_probe(RouteId('Z')), Err(Error::UnknownRoute));
}

#[test]
fn separate_routes_can_share_a_server() {
    let mut p = profile();
    p.routes[1].hops = vec![ServerId(1)];
    let mut c = Controller::new(p, ModelEngine::default(), ModelNetwork::default()).unwrap();
    for id in [A, B] {
        issue(&mut c, Action::Connect(id)).unwrap();
        let probe = c.begin_probe(id).unwrap();
        c.finish_probe(probe, healthy(A)).unwrap();
    }
    let b = *c.state(B).unwrap();
    assert_ne!(c.state(A).unwrap().resources.owner, b.resources.owner);
    c.fault(c.state(A).unwrap().instance, Fault::Tun).unwrap();
    retry_due(&mut c, A).unwrap();
    assert_eq!(*c.state(B).unwrap(), b);
    assert_eq!(b.transport, Transport::Available);
}

#[test]
fn only_an_actual_tree_root_can_receive_a_grant() {
    let mut c = online();
    for (group, until) in [(IDE_GIT, 20), (IDE, 0)] {
        assert_eq!(
            issue(&mut c, Action::AllowDirect(A, Group::Tree(group), until)),
            Err(Error::InvalidGrant)
        );
        assert_eq!(c.decide(process(IDE_GIT)), Decision::Via(A, Path::Tree));
    }
    issue(&mut c, Action::AllowDirect(A, Group::Tree(IDE), 20)).unwrap();
    issue(&mut c, Action::Connect(A)).unwrap();
    assert_eq!(c.state(A).unwrap().resources.direct_closures, 1);
    blocked(&c, IDE_GIT);
    confirm(&mut c, A).unwrap();
    assert_eq!(c.decide(process(IDE_GIT)), Decision::Via(A, Path::Tree));
}

#[test]
fn policy_edits_discard_affected_inflight_checks_only() {
    let mut c = online();
    let pending = c.begin_probe(A).unwrap();
    let retained = c.begin_probe(B).unwrap();
    let b = *c.state(B).unwrap();
    let mut changed = profile();
    changed.apps.push((App::Other, A));
    issue(&mut c, Action::Replace(changed)).unwrap();
    assert_eq!(c.finish_probe(pending, healthy(A)), Err(Error::StaleEvent));
    assert_eq!(*c.state(B).unwrap(), b);
    c.finish_probe(retained, healthy(B)).unwrap();
    confirm(&mut c, A).unwrap();
}

#[test]
fn restart_supersedes_timers_without_losing_the_delay() {
    let mut c = online();
    c.fault(c.state(A).unwrap().instance, Fault::Dns).unwrap();
    let old = c.timer(A).unwrap();
    c.restart().unwrap();
    assert_eq!(old.due, c.timer(A).unwrap().due);
    c.advance(old.due).unwrap();
    assert_eq!(c.retry(old), Err(Error::StaleEvent));
    retry_due(&mut c, A).unwrap();
    confirm(&mut c, A).unwrap();
    assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
}

#[test]
fn compound_failure_keeps_all_losses_and_requires_exit_review() {
    let mut c = online();
    let token = c.begin_probe(A).unwrap();
    c.finish_probe(
        token,
        Probe {
            protection: Protection::Broken,
            engine: false,
            tun: false,
            dns: false,
            ..healthy(B)
        },
    )
    .unwrap();
    blocked(&c, CHROME);
    let state = c.state(A).unwrap();
    assert_eq!(state.protection, Protection::Broken);
    assert_eq!(state.recovery, Recovery::NeedsConfig);
    issue(&mut c, Action::Stop(A)).unwrap();
    start_ready(&mut c, A).unwrap();
    let r = c.state(A).unwrap().resources;
    assert_eq!((r.starts, r.tuns, r.dns), (2, 2, 2));
}

#[test]
fn fault_sequences_never_escape_and_recovery_restores_service() {
    const FAULTS: [Fault; 7] = [
        Fault::Engine,
        Fault::Tun,
        Fault::Dns,
        Fault::Path,
        Fault::Offline,
        Fault::Protection,
        Fault::WrongExit,
    ];
    // All length-four sequences of seven faults, retry, probe and cancellation.
    for sequence in 0..10_000 {
        let mut c = online();
        let b = *c.state(B).unwrap();
        let mut available = true;
        let mut digits = sequence;
        for _ in 0..4 {
            let event = digits % 10;
            digits /= 10;
            match event {
                0..=6 => {
                    c.fault(c.state(A).unwrap().instance, FAULTS[event])
                        .unwrap();
                    available = false;
                }
                7 => {
                    if c.timer(A).is_ok() {
                        retry_due(&mut c, A).unwrap();
                    }
                }
                8 => match confirm(&mut c, A) {
                    Ok(()) => available = true,
                    Err(Error::WrongState) => assert!(!available),
                    other => panic!("unexpected probe result {other:?}"),
                },
                _ => issue(&mut c, Action::Dismiss(Dismissal::Cancel)).unwrap(),
            }
            for app in [CHROME, IDE_GIT] {
                let action = c.decide(process(app));
                if available {
                    assert_eq!(action, Decision::Via(A, Path::Tree));
                } else {
                    assert!(
                        matches!(action, Decision::Block(_)),
                        "sequence {sequence}, {action:?}"
                    );
                }
            }
            assert_eq!(*c.state(B).unwrap(), b);
            assert_eq!(c.decide(process(FIREFOX)), Decision::Via(B, Path::Tree));
        }
        if c.state(A).unwrap().recovery == Recovery::NeedsConfig {
            issue(&mut c, Action::Stop(A)).unwrap();
            issue(&mut c, Action::Connect(A)).unwrap();
        } else if c.timer(A).is_ok() {
            retry_due(&mut c, A).unwrap();
        }
        confirm(&mut c, A).unwrap();
        assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
    }
}
