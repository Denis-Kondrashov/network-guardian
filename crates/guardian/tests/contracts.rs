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
