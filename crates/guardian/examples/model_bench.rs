//! Synthetic release measurements. No real processes or network operations.
use guardian::{adapters::*, domain::*, runtime::*, scenario::*};
use std::{hint::black_box, time::Instant};

fn average_ns(count: u32, mut run: impl FnMut(u32)) -> u128 {
    let start = Instant::now();
    for i in 0..count {
        run(i);
    }
    start.elapsed().as_nanos() / u128::from(count)
}

fn main() {
    println!("size register_ns tree_decision_ns site_decision_ns replace_ns fault_ns retry_confirm_ns rss_KiB");
    for size in [10, 100, 1000, 10000] {
        let mut policy = profile();
        policy.sites = (0..size).map(|i| (format!("host{i}.test"), B)).collect();
        let mut c = Controller::new(
            policy.clone(),
            ModelEngine::default(),
            ModelNetwork::default(),
        )
        .unwrap();
        register_apps(&mut c).unwrap();
        start_ready(&mut c, A).unwrap();
        start_ready(&mut c, B).unwrap();
        let mut leaf = IDE;
        let register = average_ns(size, |i| {
            let child = pid(100 + i);
            c.register(child, App::Git, Origin::Child(leaf)).unwrap();
            leaf = child;
        });
        let tree = average_ns(10000, |_| {
            assert_eq!(
                black_box(&c).decide(process(black_box(leaf))),
                Decision::Via(A, Path::Tree)
            );
        });
        let name = format!("host{}.test", size - 1);
        let site = average_ns(1000, |_| {
            assert_eq!(
                black_box(&c).decide(flow(GIT, Destination::Confirmed(black_box(&name)))),
                Decision::Via(B, Path::Site)
            );
        });
        let replace = average_ns(20, |i| {
            let mut next = policy.clone();
            next.sites[0].0 = format!("changed{i}.test");
            issue(&mut c, Action::Replace(next)).unwrap();
        });
        let mut fault = 0;
        let mut repair = 0;
        for _ in 0..10000 {
            let instance = c.state(A).unwrap().instance;
            let start = Instant::now();
            c.fault(instance, Fault::Engine).unwrap();
            fault += start.elapsed().as_nanos();
            let start = Instant::now();
            retry_due(&mut c, A).unwrap();
            confirm(&mut c, A).unwrap();
            repair += start.elapsed().as_nanos();
            assert_eq!(c.decide(process(leaf)), Decision::Via(A, Path::Tree));
        }
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let rss = status
            .lines()
            .find(|s| s.starts_with("VmRSS:"))
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap();
        println!(
            "{size} {register} {tree} {site} {replace} {} {} {rss}",
            fault / 10000,
            repair / 10000
        );
    }
}
