use guardian::{adapters::*, domain::*, runtime::*, scenario::*};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn b_keeps_its_tcp_session_while_a_recovers() {
    verify(A, CHROME, B, FIREFOX);
}

#[test]
fn a_keeps_its_tcp_session_while_b_recovers() {
    verify(B, FIREFOX, A, CHROME);
}

fn verify(victim: RouteId, lost: ProcessId, survivor: RouteId, kept: ProcessId) {
    let deadline = Instant::now() + Duration::from_secs(12);
    let workers = Rc::new(RefCell::new(BTreeMap::new()));
    let engine = LocalEngine {
        workers: Rc::clone(&workers),
        deadline,
    };
    let mut c = Coordinator::new(profile(), engine, ModelNetwork::default()).unwrap();
    register_apps(&mut c).unwrap();
    start_ready(&mut c, victim).unwrap();
    start_ready(&mut c, survivor).unwrap();
    let initial = *c.state(survivor).unwrap();
    let old = c.state(victim).unwrap().instance;
    let broken = Session::connect(&workers.borrow()[&victim], deadline).unwrap();
    // The worker closes its listener after one accept. This stream is never replaced.
    let live = Session::connect(&workers.borrow()[&survivor], deadline).unwrap();
    let original = live.identity();
    broken.exchange(1).unwrap();
    live.exchange(1).unwrap();
    assert_eq!(c.decide(process(lost)), Decision::Via(victim, Path::Tree));

    workers
        .borrow_mut()
        .get_mut(&victim)
        .unwrap()
        .crash(deadline)
        .unwrap();
    broken.expect_closed().unwrap();
    c.fault(old, Fault::Engine).unwrap();
    assert!(matches!(c.decide(process(lost)), Decision::Block(_)));
    assert_eq!(c.decide(process(kept)), Decision::Via(survivor, Path::Tree));
    live.exchange(2).unwrap();

    retry_due(&mut c, victim).unwrap();
    let fresh = c.state(victim).unwrap().instance;
    assert!(fresh.generation > old.generation);
    assert!(matches!(c.decide(process(lost)), Decision::Block(_)));
    live.exchange(3).unwrap();
    let replacement = Session::connect(&workers.borrow()[&victim], deadline).unwrap();
    assert_ne!(replacement.pid, broken.pid);
    replacement.exchange(1).unwrap();
    confirm(&mut c, victim).unwrap();
    assert_eq!(c.decide(process(lost)), Decision::Via(victim, Path::Tree));
    replacement.exchange(2).unwrap();
    live.exchange(4).unwrap();
    assert_eq!(live.identity(), original);
    assert_eq!(*c.state(survivor).unwrap(), initial);
    assert_eq!(initial.resources.starts, 1);
    assert_eq!(initial.recoveries, 0);
    assert_eq!(c.state(victim).unwrap().recoveries, 1);
    assert_eq!(c.state(victim).unwrap().resources.starts, 2);
    let mut pool = workers.borrow_mut();
    let worker = pool.get_mut(&survivor).unwrap();
    assert_eq!(worker.child.id(), live.pid);
    assert!(worker.child.try_wait().unwrap().is_none());
    drop(pool);
    println!("{} PID {} -> {}, generation {} -> {}, old TCP closed | {} PID {}, fd {}, {} -> {}, replies 1,2,3,4, starts {}, recoveries {}",
        victim.0,broken.pid,replacement.pid,old.generation,fresh.generation,
        survivor.0,live.pid,original.0,original.1,original.2,initial.resources.starts,initial.recoveries);
    for id in [survivor, victim] {
        issue(&mut c, Action::Stop(id)).unwrap();
    }
    assert!(workers.borrow().is_empty());
    assert!(Instant::now() < deadline);
}

const OP_TIMEOUT: Duration = Duration::from_secs(3);

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .map(|d| d.min(OP_TIMEOUT))
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

struct Worker {
    child: Child,
    address: SocketAddr,
}

impl Worker {
    fn spawn(deadline: Instant) -> io::Result<Self> {
        remaining(deadline)?;
        let child = Command::new(env!("CARGO_BIN_EXE_ng-sim"))
            .arg("__worker")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut worker = Self {
            child,
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        };
        let mut pipe = worker
            .child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing readiness pipe"))?;
        // A blocking pipe read cannot hold the test thread past the startup deadline.
        let (sender, receiver) = mpsc::sync_channel(1);
        let reader = thread::spawn(move || {
            let mut header = [0; 6];
            let _ = sender.send(pipe.read_exact(&mut header).map(|_| header));
        });
        let ready = receiver
            .recv_timeout(remaining(deadline)?)
            .map_err(io::Error::other)?;
        reader
            .join()
            .map_err(|_| io::Error::other("readiness thread failed"))?;
        let ready = ready?;
        let port = u16::from_be_bytes([ready[4], ready[5]]);
        if &ready[..4] != b"NG01" || port == 0 {
            return Err(io::Error::other("bad readiness frame"));
        }
        worker.address.set_port(port);
        Ok(worker)
    }

    fn crash(&mut self, deadline: Instant) -> io::Result<()> {
        assert!(self.child.try_wait()?.is_none());
        self.child.kill()?;
        let status = self.reap(deadline)?;
        assert!(status.signal().is_some());
        Ok(())
    }

    fn reap(&mut self, deadline: Instant) -> io::Result<std::process::ExitStatus> {
        let limit = deadline.min(Instant::now() + OP_TIMEOUT);
        while self.child.try_wait()?.is_none() {
            thread::sleep(remaining(limit)?.min(Duration::from_millis(2)));
        }
        // try_wait has already reaped the process and cached its status.
        self.child.wait()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Also reap a partially started child if readiness or an assertion failed.
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            if let Err(e) = self.reap(Instant::now() + OP_TIMEOUT) {
                eprintln!("child cleanup failed: {e}");
            }
        }
    }
}

struct LocalEngine {
    workers: Rc<RefCell<BTreeMap<RouteId, Worker>>>,
    deadline: Instant,
}

impl Engine for LocalEngine {
    fn start(&mut self, instance: Instance) -> Result<(), Error> {
        let mut workers = self.workers.borrow_mut();
        if workers.contains_key(&instance.route) {
            return Err(Error::Duplicate);
        }
        let worker = Worker::spawn(self.deadline).map_err(|err| {
            eprintln!("worker startup failed: {err}");
            Error::Adapter(Operation::Start)
        })?;
        workers.insert(instance.route, worker);
        Ok(())
    }

    fn stop(&mut self, route: RouteId) -> Result<(), Error> {
        let Some(mut worker) = self.workers.borrow_mut().remove(&route) else {
            return Ok(());
        };
        let err = |_| Error::Adapter(Operation::Stop);
        if worker.child.try_wait().map_err(err)?.is_none() {
            worker.crash(self.deadline).map_err(err)?;
        }
        Ok(())
    }
}

struct Session {
    stream: TcpStream,
    pid: u32,
    deadline: Instant,
}

impl Session {
    fn connect(worker: &Worker, deadline: Instant) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&worker.address, remaining(deadline)?)?;
        Ok(Self {
            stream,
            pid: worker.child.id(),
            deadline,
        })
    }

    fn identity(&self) -> (i32, SocketAddr, SocketAddr) {
        (
            self.stream.as_raw_fd(),
            self.stream.local_addr().unwrap(),
            self.stream.peer_addr().unwrap(),
        )
    }

    fn exchange(&self, number: u64) -> io::Result<()> {
        let mut stream = &self.stream;
        stream.set_write_timeout(Some(remaining(self.deadline)?))?;
        stream.write_all(&number.to_be_bytes())?;
        stream.set_read_timeout(Some(remaining(self.deadline)?))?;
        let mut reply = [0; 16];
        stream.read_exact(&mut reply)?;
        assert_eq!(reply[..4], self.pid.to_be_bytes());
        assert_eq!(reply[4..6], self.stream.local_addr()?.port().to_be_bytes());
        assert_eq!(reply[6..8], self.stream.peer_addr()?.port().to_be_bytes());
        assert_eq!(reply[8..], number.to_be_bytes());
        remaining(self.deadline)?;
        Ok(())
    }

    fn expect_closed(&self) -> io::Result<()> {
        self.stream
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        match (&self.stream).read(&mut [0]) {
            Ok(0) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(io::Error::other("old session still delivering")),
        }
    }
}
