use guardian::{adapters::*, domain::*, runtime::*, scenario::*};
use std::time::Instant;
fn rss() -> String {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|s| s.starts_with("VmRSS:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_string()
}
fn main() {
    let mut args = std::env::args().skip(1);
    let shape = args.next().unwrap_or_else(|| "unique".into());
    let n = match args.next().map_or(Some(2000), |s| s.parse::<u32>().ok()) {
        Some(n @ 1..=10000)
            if matches!(shape.as_str(), "same" | "wide" | "unique" | "routes")
                && args.next().is_none() =>
        {
            n
        }
        _ => {
            eprintln!("Usage: shapes [same|wide|unique|routes] [1..10000]");
            std::process::exit(2);
        }
    };
    if shape == "routes" {
        let mut p = profile();
        for i in 0..n {
            let id = RouteId(char::from_u32(0x400 + i).unwrap());
            let server = ServerId(100 + i);
            p.servers.push(Server {
                id: server,
                exit: p.servers[0].exit,
            });
            p.routes.push(RouteSpec {
                id,
                hops: vec![server],
            });
            p.sites.push((format!("name{i}.test"), id));
        }
        let timer = Instant::now();
        let mut c =
            Controller::new(p.clone(), ModelEngine::default(), ModelNetwork::default()).unwrap();
        let create = timer.elapsed().as_nanos();
        let timer = Instant::now();
        for i in 0..10 {
            p.sites[0].0 = format!("site{i}.test");
            issue(&mut c, Action::Replace(p.clone())).unwrap();
        }
        println!(
            "{shape} {n} {create} {} {}",
            timer.elapsed().as_nanos() / 10,
            rss()
        );
        return;
    }
    let mut c = setup().unwrap();
    start_ready(&mut c, A).unwrap();
    let mut parent = IDE;
    let start = Instant::now();
    for i in 0..n {
        let child = pid(100 + i);
        let app = if shape == "same" {
            App::Git
        } else {
            App::Custom(i)
        };
        c.register(
            child,
            app,
            Origin::Child(if shape == "wide" { IDE } else { parent }),
        )
        .unwrap();
        parent = child;
    }
    let reg = start.elapsed().as_nanos() / n as u128;
    let before = rss();
    c.exit(IDE).unwrap();
    for i in 0..n - 1 {
        c.exit(pid(100 + i)).unwrap();
    }
    let start = Instant::now();
    for _ in 0..1000 {
        assert_eq!(
            std::hint::black_box(&c).decide(process(parent)),
            Decision::Via(A, Path::Tree)
        );
    }
    println!(
        "{shape} {n} {reg} {} {before} {}",
        start.elapsed().as_nanos() / 1000,
        rss()
    );
}
