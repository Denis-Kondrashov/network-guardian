use guardian::{adapters::*, domain::*, policy::Profile, runtime::*, scenario::*};
use std::net::Ipv4Addr;

fn route(i: u32) -> RouteId {
    RouteId(char::from_u32(0x400 + i).unwrap())
}

fn probe(c: &mut Controller, i: u32) {
    let token = c.begin_probe(route(i)).unwrap();
    let mut proof = healthy(A);
    proof.exit = Some(Ipv4Addr::new(192, 0, 2, (i / 2 + 1) as u8));
    c.finish_probe(token, proof).unwrap();
}

fn scaled(n: u32) -> Controller {
    let p = Profile {
        servers: (0..n.div_ceil(2))
            .map(|i| Server {
                id: ServerId(i),
                exit: Ipv4Addr::new(192, 0, 2, (i + 1) as u8),
            })
            .collect(),
        routes: (0..n)
            .map(|i| RouteSpec {
                id: route(i),
                hops: vec![ServerId(i / 2)],
            })
            .collect(),
        apps: (0..2 * n).map(|i| (App::Custom(i), route(i / 2))).collect(),
        docker: route(0),
        sites: vec![],
    };
    let mut c = Controller::new(p, ModelEngine::default(), ModelNetwork::default()).unwrap();
    for i in 0..n {
        for j in [2 * i, 2 * i + 1] {
            c.register(pid(j + 1), App::Custom(j), Origin::Controlled)
                .unwrap();
        }
        issue(&mut c, Action::Connect(route(i))).unwrap();
        probe(&mut c, i);
    }
    c
}

fn expect_pair(c: &Controller, i: u32, ready: bool) {
    for root in [pid(2 * i + 1), pid(2 * i + 2)] {
        let decision = c.decide(process(root));
        if ready {
            assert_eq!(decision, Decision::Via(route(i), Path::Tree));
        } else {
            assert!(matches!(decision, Decision::Block(_)));
        }
    }
}

#[test]
fn one_to_one_hundred_routes_recover_without_touching_neighbors() {
    for n in [1, 2, 3, 5, 10, 25, 50, 100] {
        let mut c = scaled(n);
        let original: Vec<_> = (0..n).map(|i| *c.state(route(i)).unwrap()).collect();
        for i in 0..n {
            expect_pair(&c, i, true);
            let before = original[i as usize];
            assert_eq!(before.resources.owner, route(i));
            c.fault(before.instance, Fault::Dns).unwrap();
            expect_pair(&c, i, false);
            assert_eq!(c.timer(route(i)).unwrap().due, 1);
            for j in i + 1..n {
                assert_eq!(*c.state(route(j)).unwrap(), original[j as usize]);
                expect_pair(&c, j, true);
            }
            c.fault(before.instance, Fault::Protection).unwrap();
            c.fault(before.instance, Fault::Tun).unwrap();
            c.fault(before.instance, Fault::Engine).unwrap();
            assert_eq!(c.state(route(i)).unwrap().protection, Protection::Broken);
        }
        c.advance(1).unwrap();
        let down: Vec<_> = (0..n).map(|i| *c.state(route(i)).unwrap()).collect();
        for i in (0..n).rev() {
            let timer = c.timer(route(i)).unwrap();
            c.retry(timer).unwrap();
            expect_pair(&c, i, false);
            probe(&mut c, i);
            expect_pair(&c, i, true);
            let s = c.state(route(i)).unwrap();
            let r = s.resources;
            assert_eq!(
                (r.starts, r.tuns, r.dns, s.recoveries, s.instance.generation),
                (2, 2, 2, 1, 2)
            );
            for j in 0..i {
                assert_eq!(*c.state(route(j)).unwrap(), down[j as usize]);
                expect_pair(&c, j, false);
            }
        }
        for i in 0..n {
            issue(
                &mut c,
                Action::AllowDirect(route(i), Group::Tree(pid(2 * i + 1)), 2 + u64::from(i)),
            )
            .unwrap();
        }
        for i in 0..n {
            assert_eq!(
                c.decide(process(pid(2 * i + 1))),
                Decision::Direct(Direct::Temporary)
            );
            assert_eq!(
                c.decide(process(pid(2 * i + 2))),
                Decision::Block(Block::Stopped)
            );
            c.advance(2 + u64::from(i)).unwrap();
            expect_pair(&c, i, false);
            assert_eq!(c.state(route(i)).unwrap().resources.direct_closures, 1);
        }
    }
}

#[test]
fn seeded_long_sequences_require_both_safety_and_availability() {
    // Track permissions independently of State, including the scope of consent.
    for seed in 1..=64_u64 {
        let mut bits = seed;
        let mut c = setup().unwrap();
        start_ready(&mut c, A).unwrap();
        start_ready(&mut c, B).unwrap();
        let mut ready = true;
        let mut grant = false;
        let mut connected = true;
        for step in 0..512 {
            bits ^= bits << 13;
            bits ^= bits >> 7;
            bits ^= bits << 17;
            confirm(&mut c, B).unwrap();
            let b = *c.state(B).unwrap();
            let event = bits % 13;
            match event {
                0..=5 if connected => {
                    let fault = [
                        Fault::Engine,
                        Fault::Dns,
                        Fault::Protection,
                        Fault::Offline,
                        Fault::Path,
                        Fault::Tun,
                    ][event as usize];
                    c.fault(c.state(A).unwrap().instance, fault).unwrap();
                    ready = false;
                }
                6 => {
                    issue(&mut c, Action::Stop(A)).unwrap();
                    ready = false;
                    connected = false;
                    grant = false;
                }
                7 => {
                    let until = c.now() + 3;
                    issue(&mut c, Action::AllowDirect(A, Group::Tree(IDE), until)).unwrap();
                    ready = false;
                    connected = false;
                    grant = true;
                }
                8 if grant => {
                    c.advance(c.now() + 3).unwrap();
                    grant = false;
                }
                9..=11 => {
                    if !connected {
                        issue(&mut c, Action::Connect(A)).unwrap();
                    } else if !ready {
                        retry_due(&mut c, A).unwrap();
                    }
                    confirm(&mut c, A).unwrap();
                    connected = true;
                    grant = false;
                    ready = true;
                }
                _ => issue(&mut c, Action::Dismiss(Dismissal::Failure)).unwrap(),
            }
            for app in [CHROME, IDE_GIT] {
                let decision = c.decide(process(app));
                let valid = if ready {
                    decision == Decision::Via(A, Path::Tree)
                } else if grant && app == IDE_GIT {
                    decision == Decision::Direct(Direct::Temporary)
                } else {
                    matches!(decision, Decision::Block(_))
                };
                assert!(valid, "seed {seed}, step {step}: {decision:?}");
            }
            assert_eq!(c.decide(process(GIT)), Decision::Direct(Direct::Unbound));
            assert_eq!(c.decide(process(FIREFOX)), Decision::Via(B, Path::Tree));
            assert_eq!(*c.state(B).unwrap(), b);
        }
    }
}
