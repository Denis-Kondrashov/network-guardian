//! Single-session loopback worker for Cargo integration tests.
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::time::{Duration, Instant};
use std::{process, thread};

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .map(|d| d.min(Duration::from_secs(5)))
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

pub fn run() -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(12);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let mut stdout = io::stdout().lock();
    stdout.write_all(b"NG01")?;
    stdout.write_all(&port.to_be_bytes())?;
    stdout.flush()?;
    drop(stdout);

    let accept_by = Instant::now() + Duration::from_secs(5);
    let (mut stream, peer) = loop {
        match listener.accept() {
            Ok(connection) => break connection,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(remaining(accept_by)?.min(Duration::from_millis(2)))
            }
            Err(e) => return Err(e),
        }
    };
    drop(listener);
    stream.set_nonblocking(false)?;
    let mut reply = [0; 16];
    reply[..4].copy_from_slice(&process::id().to_be_bytes());
    reply[4..6].copy_from_slice(&peer.port().to_be_bytes());
    reply[6..8].copy_from_slice(&port.to_be_bytes());
    for expected in 1_u64.. {
        let mut request = [0; 8];
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        stream.read_exact(&mut request)?;
        if request != expected.to_be_bytes() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "out of order"));
        }
        reply[8..].copy_from_slice(&expected.to_be_bytes());
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        stream.write_all(&reply)?;
    }
    Ok(())
}
