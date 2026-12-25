//! Fixed guest fixture. Only the bootstrap runs with the privileges needed
//! to join the namespace. All workload commands run after setpriv and exec.
use super::*;
use std::{
    os::{
        fd::{AsFd, OwnedFd},
        unix::process::CommandExt,
    },
    process::{Command, Stdio},
};

pub(super) const LANES: usize = 3;

fn socket(fd: impl AsFd) -> Result<UnixStream> {
    let stream = UnixStream::from(fd.as_fd().try_clone_to_owned()?);
    stream.set_read_timeout(Some(Duration::from_secs(25)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    Ok(stream)
}

fn wait(stream: &mut UnixStream) -> Result<u8> {
    let mut cmd = [0];
    stream.read_exact(&mut cmd)?;
    Ok(cmd[0])
}

pub(crate) fn verify_files(guest: &DisposableGuest) -> Result<[KernelId; 2]> {
    membership::scope(guest)?;
    let path = folder(guest);
    let parent = fs::symlink_metadata(&path)?;
    if !parent.is_dir() || parent.uid() != 0 || parent.mode() & 0o022 != 0 {
        return Err(GroupError::Scope);
    }
    for binary in ["tree_probe", "tree_leaf"] {
        let m = fs::symlink_metadata(path.join(binary))?;
        if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o6022 != 0 {
            return Err(GroupError::Scope);
        }
    }
    Ok([
        identity(path.join("tree_probe"))?,
        identity(path.join("tree_leaf"))?,
    ])
}

pub(super) fn bootstrap(guest: &DisposableGuest) -> Result<(Child, Vec<UnixStream>)> {
    verify_files(guest)?;
    let path = folder(guest);
    let mut streams = Vec::with_capacity(LANES);
    let mut pipe = || -> Result<Stdio> {
        let (local, remote) = UnixStream::pair()?;
        local.set_read_timeout(Some(Duration::from_secs(2)))?;
        local.set_write_timeout(Some(Duration::from_secs(1)))?;
        streams.push(local);
        Ok(Stdio::from(OwnedFd::from(remote)))
    };
    let mut cmd = Command::new(path.join("tree_probe"));
    cmd.env_clear()
        .args(["gate", &guest.id, &guest.run])
        .stdin(pipe()?)
        .stdout(pipe()?)
        .stderr(pipe()?);
    membership::scope(guest)?;
    Ok((cmd.spawn()?, streams))
}

pub(crate) fn folder(guest: &DisposableGuest) -> std::path::PathBuf {
    format!("/run/ngtree-{}", guest.run).into()
}

/// Entrypoint for the project's gate executable, never a user command.
pub fn gate(guest: DisposableGuest) -> Result<()> {
    let mut stream = socket(io::stdin())?;
    if wait(&mut stream)? != b'J' {
        return Err(GroupError::Cancelled);
    }
    let scope = membership::scope(&guest)?;
    // Only the bootstrap moves, by writing zero from its own process.
    let leaf = format!(
        "/sys/fs/cgroup{scope}/ng-{}/cgroup.procs",
        std::process::id()
    );
    fs::OpenOptions::new()
        .write(true)
        .open(leaf)?
        .write_all(b"0")?;
    stream.write_all(b"J")?;
    let (program, args): (_, &[&str]) = match wait(&mut stream)? {
        b'X' => return Ok(()),
        b'E' => ("tree_probe", &["member", "0"]),
        b'L' => ("tree_leaf", &["root"]),
        _ => return Err(GroupError::Cancelled),
    };
    let mut numbers = [0; 8];
    stream.read_exact(&mut numbers)?;
    let [a, b, c, d, e, f, g, h] = numbers;
    let parent = u32::from_be_bytes([a, b, c, d]);
    let fd = u32::from_be_bytes([e, f, g, h]);
    if crate::observer::task_birth(&fs::read("/proc/self/stat")?, std::process::id())
        .is_none_or(|(ppid, _)| ppid != parent)
    {
        return Err(GroupError::Conflict);
    }
    let target = format!("--net=/proc/{parent}/fd/{fd}");
    guest.check()?;
    let error = Command::new("/usr/bin/nsenter")
        .env_clear()
        .args([
            &target,
            "--",
            "/usr/bin/setpriv",
            "--reuid=61001",
            "--regid=61001",
            "--clear-groups",
            "--bounding-set=-all",
            "--no-new-privs",
        ])
        .arg(folder(&guest).join(program))
        .args(args)
        .exec();
    Err(error.into())
}

/// The three inherited local sockets are dedicated to the three test roles.
/// They carry fixed one-byte instructions and PIDs, never executable paths.
pub fn member(depth: usize, after_exec: bool) -> Result<()> {
    if !membership::unprivileged(&fs::read_to_string("/proc/self/status")?) {
        return Err(GroupError::Scope);
    }
    let mut stream = match depth {
        0 => socket(io::stdin())?,
        1 => socket(io::stdout())?,
        2 => socket(io::stderr())?,
        _ => return Err(GroupError::Limit),
    };
    let exe = std::env::current_exe()?;
    let directory = exe.parent().ok_or(GroupError::Scope)?;
    let run = directory
        .to_str()
        .and_then(|path| path.strip_prefix("/run/ngtree-"))
        .ok_or(GroupError::Scope)?;
    let prefix = format!("0::/system.slice/ngtree-{run}.service/ng-");
    let cgroup = fs::read_to_string("/proc/self/cgroup")?;
    if run.len() != 32
        || !run.bytes().all(|b| b.is_ascii_hexdigit())
        || cgroup
            .trim()
            .strip_prefix(&prefix)
            .and_then(|s| s.parse::<u32>().ok())
            .is_none_or(|pid| pid == 0 || (depth == 0 && pid != std::process::id()))
        || exe
            != directory.join(if after_exec {
                "tree_leaf"
            } else {
                "tree_probe"
            })
    {
        return Err(GroupError::Scope);
    }
    stream.write_all(if after_exec && depth != 0 { b"T" } else { b"R" })?;
    let mut started = false;
    let mut child = None;
    let mut messages = 0_u64;
    loop {
        match wait(&mut stream)? {
            b'P' => {
                // Only acknowledged workload members span the four idle
                // windows. The privileged gate retains its short timeout.
                stream.set_read_timeout(Some(Duration::from_secs(120)))?;
                started = true;
                stream.write_all(b"P")?;
            }
            b'X' => return Ok(()),
            b'M' if started => {
                // The member supplies its own payload. No IP descriptor
                // or choice of destination crosses the private lane.
                messages = messages.checked_add(1).ok_or(GroupError::Limit)?;
                stream.write_all(&std::process::id().to_be_bytes())?;
                stream.write_all(&messages.to_be_bytes())?;
            }
            b'D' if started => {
                let udp = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
                let errno = match udp.send_to(b"ng-direct", (std::net::Ipv4Addr::LOCALHOST, 24002))
                {
                    Ok(_) => 0,
                    Err(error) => error.raw_os_error().unwrap_or(-1),
                };
                stream.write_all(&errno.to_be_bytes())?;
            }
            b'S' if started && depth + 1 < LANES && child.is_none() => {
                let process = Command::new(directory.join("tree_probe"))
                    .env_clear()
                    .arg("member")
                    .arg((depth + 1).to_string())
                    .spawn()?;
                stream.write_all(&process.id().to_be_bytes())?;
                child = Some(process);
            }
            b'T' if depth == 1 && started && !after_exec && child.is_none() => {
                let e = Command::new(directory.join("tree_leaf")).env_clear().exec();
                return Err(e.into());
            }
            _ => return Err(GroupError::Protocol),
        }
    }
}
