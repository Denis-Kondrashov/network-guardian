//! One pinned, non-transferable TCP connection to the disposable receiver.
//! The guest owner publishes its PID and birth ticks in the verified directory.
use super::*;
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    os::unix::fs::MetadataExt,
    time::Instant,
};

const ENDPOINT: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 24001));
const LIMIT: Duration = Duration::from_millis(700);

pub(super) struct Channel {
    stream: TcpStream,
    peer: (u32, u64),
    fd: u32,
    inode: u64,
}

fn receiver(boot: &DisposableGuest) -> PathResult<(u32, u64)> {
    boot.check()?;
    let file = helper::folder(boot).join("receiver");
    let m = fs::symlink_metadata(&file)?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 || m.len() > 64 || m.nlink() != 1 {
        return Err(PathError::Owner);
    }
    let data = fs::read_to_string(file)?;
    let (pid, ticks) = data.trim().split_once(' ').ok_or(PathError::Owner)?;
    let pid = pid.parse::<u32>().map_err(|_| PathError::Owner)?;
    let ticks = ticks.parse::<u64>().map_err(|_| PathError::Owner)?;
    let stat = fs::read(format!("/proc/{pid}/stat"))?;
    if crate::observer::task_birth(&stat, pid).map(|p| p.1) != Some(ticks) || ticks == 0 {
        return Err(PathError::Owner);
    }
    Ok((pid, ticks))
}

fn peer_socket(table: &str, port: u16, inode: u64) -> bool {
    let remote = format!("0100007F:{port:04X}");
    let local = format!("0100007F:{:04X}", ENDPOINT.port());
    table.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.len() >= 10
            && fields[1] == local
            && fields[2] == remote
            && fields[3] == "01"
            && fields[7] == "61002"
            && inode != 0
            && fields[9].parse::<u64>() == Ok(inode)
    })
}

// A per-read timeout alone would restart the budget on every short read.
fn receive(stream: &mut TcpStream, mut buf: &mut [u8]) -> PathResult<()> {
    let deadline = Instant::now() + LIMIT;
    while !buf.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(PathError::Timeout);
        }
        stream.set_read_timeout(Some(remaining))?;
        let n = stream.read(buf)?;
        if n == 0 {
            return Err(PathError::Unavailable);
        }
        buf = &mut buf[n..];
    }
    if Instant::now() >= deadline {
        return Err(PathError::Timeout);
    }
    Ok(())
}

impl Channel {
    pub(super) fn connect(boot: &DisposableGuest) -> PathResult<Self> {
        let peer = receiver(boot)?;
        let mut stream = TcpStream::connect_timeout(&ENDPOINT, LIMIT)?;
        stream.set_write_timeout(Some(LIMIT))?;
        let mut banner = [0; 36];
        receive(&mut stream, &mut banner)?;
        if banner[..32] != *boot.run.as_bytes() {
            return Err(PathError::Owner);
        }
        let fd = u32::from_be_bytes(banner[32..].try_into().map_err(|_| PathError::Protocol)?);
        let inode = fs::metadata(format!("/proc/{}/fd/{fd}", peer.0))?.ino();
        Ok(Self {
            stream,
            peer,
            fd,
            inode,
        })
    }

    pub(super) fn check(&self, boot: &DisposableGuest) -> PathResult<u16> {
        let local = self.stream.local_addr()?;
        if self.stream.peer_addr()? != ENDPOINT
            || local.ip() != Ipv4Addr::LOCALHOST
            || receiver(boot)? != self.peer
        {
            return Err(PathError::Owner);
        }
        let table = fs::read_to_string("/proc/net/tcp")?;
        if !peer_socket(&table, local.port(), self.inode) {
            return Err(PathError::Unavailable);
        }
        let link = fs::read_link(format!("/proc/{}/fd/{}", self.peer.0, self.fd))?;
        if link != Path::new(&format!("socket:[{}]", self.inode)) {
            return Err(PathError::Owner);
        }
        Ok(local.port())
    }

    pub(super) fn exchange(
        &mut self,
        token: PathToken,
        payload: Option<[u8; 12]>,
    ) -> PathResult<()> {
        let mut frame = [0; 29];
        frame[0] = if payload.is_some() { b'D' } else { b'P' };
        frame[1..9].copy_from_slice(&token.launch.serial.to_be_bytes());
        frame[9..17].copy_from_slice(&token.work.sequence.to_be_bytes());
        frame[17..].copy_from_slice(&payload.unwrap_or_default());
        self.stream.write_all(&frame)?;
        let mut reply = [0; 30];
        receive(&mut self.stream, &mut reply)?;
        verify_ack(&frame, &reply)
    }

    pub(super) fn close(self) -> bool {
        self.stream.shutdown(std::net::Shutdown::Both).is_ok()
    }
}

fn verify_ack(frame: &[u8; 29], reply: &[u8; 30]) -> PathResult<()> {
    if reply[0] != b'K' || reply[1..] != *frame {
        return Err(PathError::Protocol);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reverse_tuple_uid_state_and_socket_must_all_match() {
        let row = "0: 0100007F:5DC1 0100007F:ABCD 01 x y z 61002 0 12345";
        assert!(peer_socket(row, 0xabcd, 12345));
        for (from, to) in [
            ("61002", "61001"),
            ("12345", "12346"),
            ("5DC1", "5DC2"),
            ("ABCD", "ABCE"),
            (" 01 ", " 06 "),
        ] {
            assert!(!peer_socket(&row.replace(from, to), 0xabcd, 12345));
        }
    }
    #[test]
    fn a_probe_other_member_or_late_ack_cannot_confirm_delivery() {
        let mut frame = [0; 29];
        frame[0] = b'D';
        let mut ack = [0; 30];
        ack[0] = b'K';
        ack[1..].copy_from_slice(&frame);
        assert_eq!(verify_ack(&frame, &ack), Ok(()));
        for i in 0..ack.len() {
            ack[i] ^= 1;
            assert_eq!(verify_ack(&frame, &ack), Err(PathError::Protocol));
            ack[i] ^= 1;
        }
    }

    #[test]
    fn partial_reply_times_out_while_the_peer_keeps_the_connection_open() {
        use std::net::TcpListener;
        let (_, _, token) = super::super::tests::setup();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        stream.set_write_timeout(Some(LIMIT)).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(LIMIT)).unwrap();
        let channel = Channel {
            stream,
            peer: (1, 1),
            fd: 1,
            inode: 1,
        };
        std::thread::scope(|scope| {
            let stalled = scope.spawn(move || {
                let mut channel = channel;
                let result = channel.exchange(token, None);
                (result, channel)
            });
            let mut request = [0; 29];
            peer.read_exact(&mut request).unwrap();
            assert_eq!(request[0], b'P');
            peer.write_all(b"K").unwrap();
            let (result, channel) = stalled.join().unwrap();
            assert_eq!(result, Err(PathError::Timeout));
            assert!(channel.close());
            assert_eq!(peer.read(&mut request).unwrap(), 0);
        });
    }
}
