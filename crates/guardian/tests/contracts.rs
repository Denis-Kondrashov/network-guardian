use guardian::{adapters::*, domain::*, runtime::*, scenario::*};

#[test]
fn adapter_contract_is_route_local_and_errors_are_observable() {
    for failure in [
        None,
        Some(Operation::CreateTun),
        Some(Operation::CreateDns),
        Some(Operation::Start),
        Some(Operation::Stop),
    ] {
        let mut c = Coordinator::new(
            profile(),
            ModelEngine::failing(A, failure),
            ModelNetwork::failing(A, failure),
        )
        .unwrap();
        register_apps(&mut c).unwrap();
        start_ready(&mut c, B).unwrap();
        let b = *c.state(B).unwrap();
        let start = issue(&mut c, Action::Connect(A));
        if let Some(op @ (Operation::CreateTun | Operation::CreateDns | Operation::Start)) = failure
        {
            assert_eq!(start, Err(Error::Adapter(op)));
            assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
            retry_due(&mut c, A).unwrap();
        } else {
            start.unwrap();
        }
        confirm(&mut c, A).unwrap();
        assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
        let result = issue(&mut c, Action::Stop(A));
        if failure == Some(Operation::Stop) {
            assert_eq!(result, Err(Error::Adapter(Operation::Stop)));
            issue(&mut c, Action::Stop(A)).unwrap();
        } else {
            result.unwrap();
        }
        assert_eq!(c.state(A).unwrap().resources.starts, 1);
        assert_eq!(c.state(A).unwrap().resources.tuns, 1);
        assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
        assert_eq!(*c.state(B).unwrap(), b);
        assert_eq!(c.decide(process(FIREFOX)), Decision::Via(B, Path::Tree));
    }
}

#[test]
fn failed_direct_cleanup_cannot_admit_tunnel_traffic() {
    let mut c = Coordinator::new(
        profile(),
        ModelEngine::default(),
        ModelNetwork::failing(A, Some(Operation::CloseDirect)),
    )
    .unwrap();
    register_apps(&mut c).unwrap();
    start_ready(&mut c, A).unwrap();
    start_ready(&mut c, B).unwrap();
    issue(&mut c, Action::AllowDirect(A, Group::Tree(CHROME), 5)).unwrap();
    issue(&mut c, Action::AllowDirect(B, Group::Tree(FIREFOX), 5)).unwrap();
    assert_eq!(c.advance(5), Err(Error::Adapter(Operation::CloseDirect)));
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    assert!(matches!(c.decide(process(FIREFOX)), Decision::Block(_)));
    assert_eq!(c.state(B).unwrap().resources.direct_closures, 1);
    assert_eq!(
        issue(&mut c, Action::Replace(profile())),
        Err(Error::WrongState)
    );
    assert_eq!(c.begin_probe(A), Err(Error::WrongState));
    start_ready(&mut c, A).unwrap();
    assert_eq!(c.state(A).unwrap().resources.direct_closures, 1);
    assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
}

#[test]
fn a_failed_stop_cannot_grant_direct_access() {
    let mut c = Coordinator::new(
        profile(),
        ModelEngine::failing(A, Some(Operation::Stop)),
        ModelNetwork::default(),
    )
    .unwrap();
    register_apps(&mut c).unwrap();
    start_ready(&mut c, A).unwrap();
    let allow = Action::AllowDirect(A, Group::Tree(CHROME), 5);
    assert_eq!(
        c.command(2, c.version(), allow.clone()),
        Err(Error::Adapter(Operation::Stop))
    );
    assert_eq!(c.command(2, c.version(), allow), Err(Error::Replay));
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    start_ready(&mut c, A).unwrap();
    assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
}

#[test]
fn restart_retries_unfinished_direct_cleanup() {
    let mut c = Coordinator::new(
        profile(),
        ModelEngine::default(),
        ModelNetwork::failing(A, Some(Operation::CloseDirect)),
    )
    .unwrap();
    register_apps(&mut c).unwrap();
    issue(&mut c, Action::AllowDirect(A, Group::Tree(CHROME), 1)).unwrap();
    assert_eq!(c.advance(1), Err(Error::Adapter(Operation::CloseDirect)));
    c.restart().unwrap();
    assert_eq!(c.state(A).unwrap().resources.direct_closures, 1);
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    issue(&mut c, Action::Replace(profile())).unwrap();
}

#[test]
fn failed_stop_cannot_be_bypassed_by_removing_the_rule() {
    let mut c = Coordinator::new(
        profile(),
        ModelEngine::failing(A, Some(Operation::Stop)),
        ModelNetwork::default(),
    )
    .unwrap();
    register_apps(&mut c).unwrap();
    start_ready(&mut c, A).unwrap();
    assert_eq!(
        issue(&mut c, Action::Stop(A)),
        Err(Error::Adapter(Operation::Stop))
    );
    let mut next = profile();
    next.apps.retain(|(app, _)| *app != App::Chrome);
    let result = issue(&mut c, Action::Replace(next.clone()));
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    assert_eq!(result, Err(Error::WrongState));
    c.restart().unwrap();
    issue(&mut c, Action::Replace(next)).unwrap();
    assert_eq!(c.decide(process(CHROME)), Decision::Direct(Direct::Unbound));
}

#[test]
fn failed_engine_stop_during_repair_keeps_all_other_losses() {
    let mut c = Controller::new(
        profile(),
        ModelEngine::failing(A, Some(Operation::Stop)),
        ModelNetwork::default(),
    )
    .unwrap();
    register_apps(&mut c).unwrap();
    start_ready(&mut c, A).unwrap();
    start_ready(&mut c, B).unwrap();
    let other = *c.state(B).unwrap();
    let original = *c.state(A).unwrap();
    for fault in [Fault::Engine, Fault::Tun, Fault::Dns] {
        c.fault(original.instance, fault).unwrap();
    }
    assert_eq!(retry_due(&mut c, A), Err(Error::Adapter(Operation::Stop)));
    assert_eq!(c.state(A).unwrap().resources, original.resources);
    assert_eq!(c.timer(A).unwrap().due, c.now() + 2);
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    retry_due(&mut c, A).unwrap();
    confirm(&mut c, A).unwrap();
    let r = c.state(A).unwrap().resources;
    assert_eq!((r.starts, r.tuns, r.dns), (2, 2, 2));
    assert_eq!(*c.state(B).unwrap(), other);
    assert_eq!(c.decide(process(CHROME)), Decision::Via(A, Path::Tree));
}

#[test]
fn new_grant_cannot_implicitly_retry_failed_cleanup() {
    let mut c = Controller::new(
        profile(),
        ModelEngine::default(),
        ModelNetwork::failing(A, Some(Operation::CloseDirect)),
    )
    .unwrap();
    register_apps(&mut c).unwrap();
    issue(&mut c, Action::AllowDirect(A, Group::Tree(CHROME), 1)).unwrap();
    assert_eq!(c.advance(1), Err(Error::Adapter(Operation::CloseDirect)));
    let grant = Action::AllowDirect(A, Group::Tree(CHROME), 10);
    assert_eq!(issue(&mut c, grant.clone()), Err(Error::WrongState));
    assert!(matches!(c.decide(process(CHROME)), Decision::Block(_)));
    issue(&mut c, Action::Stop(A)).unwrap();
    issue(&mut c, grant).unwrap();
    assert_eq!(
        c.decide(process(CHROME)),
        Decision::Direct(Direct::Temporary)
    );
}
