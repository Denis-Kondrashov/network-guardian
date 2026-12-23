// Run the CLI scenario in a single isolated test process so that concurrent
// tests cannot change the descriptor count between measurements.
#[path = "../src/bin/ng-linux/demo.rs"]
mod demo;
#[path = "../src/bin/ng-linux/output.rs"]
mod output;

use std::{fs, io, path::Path};

fn descriptors() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}

fn rss() -> String {
    fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .unwrap_or("unavailable")
        .to_owned()
}

#[test]
fn repeated_success_and_interrupted_output_release_children_and_pipes() {
    let executable = Path::new(env!("CARGO_BIN_EXE_ng-linux"));
    let mut buf = Vec::new();
    let baseline = descriptors();
    for round in 0..5 {
        buf.clear();
        demo::run(executable, &mut buf, true).unwrap();
        assert_eq!(descriptors(), baseline);
        eprintln!("round {round}, fds {baseline}, {}", rss());
    }
    // Fail immediately after receiving the initial table with three live PIDs.
    struct Interrupted(Vec<u8>);
    impl io::Write for Interrupted {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    let mut broken = Interrupted(Vec::new());
    assert_eq!(
        demo::run(executable, &mut broken, false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    let table = String::from_utf8(broken.0).unwrap();
    let mut count = 0;
    for row in table.lines().filter(|line| line.contains("Running")) {
        let pid = row
            .split_whitespace()
            .nth(2)
            .unwrap()
            .parse::<u32>()
            .unwrap();
        assert!(!Path::new(&format!("/proc/{pid}")).try_exists().unwrap());
        count += 1;
    }
    assert_eq!(count, 3);
    assert_eq!(descriptors(), baseline);
}
