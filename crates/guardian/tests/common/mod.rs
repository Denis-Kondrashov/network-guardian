use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const OP_TIMEOUT: Duration = Duration::from_secs(3);

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .map(|d| d.min(OP_TIMEOUT))
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

pub struct Worker {
    pub child: Child,
    address: SocketAddr,
}

impl Worker {
    pub fn spawn(deadline: Instant) -> io::Result<Self> {
        Self::launch(deadline, env!("CARGO_BIN_EXE_ng-sim"), "__worker")
    }

    pub fn launch(deadline: Instant, bin: &str, mode: &str) -> io::Result<Self> {
        remaining(deadline)?;
        let child = Command::new(bin)
            .arg(mode)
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
        let ready =
            remaining(deadline).and_then(|d| receiver.recv_timeout(d).map_err(io::Error::other));
        if ready.is_err() {
            let _ = worker.child.kill();
            worker.reap(Instant::now() + OP_TIMEOUT)?;
        }
        reader
            .join()
            .map_err(|_| io::Error::other("readiness thread failed"))?;
        let ready = ready??;
        let port = u16::from_be_bytes([ready[4], ready[5]]);
        if &ready[..4] != b"NG01" || port == 0 {
            return Err(io::Error::other("bad readiness frame"));
        }
        worker.address.set_port(port);
        Ok(worker)
    }

    pub fn crash(&mut self, deadline: Instant) -> io::Result<()> {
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

pub struct Session {
    stream: TcpStream,
    pub pid: u32,
    deadline: Instant,
}

impl Session {
    pub fn connect(worker: &Worker, deadline: Instant) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&worker.address, remaining(deadline)?)?;
        Ok(Self {
            stream,
            pid: worker.child.id(),
            deadline,
        })
    }

    pub fn identity(&self) -> (i32, SocketAddr, SocketAddr) {
        (
            self.stream.as_raw_fd(),
            self.stream.local_addr().unwrap(),
            self.stream.peer_addr().unwrap(),
        )
    }

    pub fn exchange(&self, number: u64) -> io::Result<()> {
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

    pub fn expect_closed(&self) -> io::Result<()> {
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
