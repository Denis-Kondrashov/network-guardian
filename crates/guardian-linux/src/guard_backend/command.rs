use super::{Failure, Result};
use guardian::runtime::Context;
use std::{
    cell::RefCell,
    fs,
    io::{ErrorKind, Read},
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Bound to a particular restricted NoCloud boot, not just a VM hostname.
#[derive(Clone)]
pub struct DisposableGuest {
    pub(crate) id: String,
    pub(crate) run: String,
    pub(super) boot: String,
}

fn read(path: &str) -> Result<String> {
    Ok(fs::read_to_string(path)?.trim().to_owned())
}

impl DisposableGuest {
    pub fn verify(id: &str, run: &str) -> Result<Self> {
        if id.len() != 36 || run.len() != 32 || !run.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Failure::Guest);
        }
        let guest = Self {
            id: id.into(),
            run: run.into(),
            boot: read("/proc/sys/kernel/random/boot_id")?,
        };
        guest.check()?;
        Ok(guest)
    }
    pub(crate) fn check(&self) -> Result<()> {
        if read("/etc/ng-lab-id")? != self.id
            || read("/proc/sys/kernel/hostname")? != "ng-lab"
            || read("/var/lib/cloud/data/instance-id")? != format!("obs-{}", self.run)
            || read("/proc/sys/kernel/random/boot_id")? != self.boot
            || !read("/proc/self/status")?
                .lines()
                .any(|l| l == "Uid:\t0\t0\t0\t0")
        {
            return Err(Failure::Guest);
        }
        Ok(())
    }
}

pub(super) struct Commands<'a> {
    pub guest: &'a DisposableGuest,
    ctx: &'a Context<'a>,
    end: Instant,
    pending: &'a RefCell<Option<Child>>,
}
impl<'a> Commands<'a> {
    pub fn new(
        guest: &'a DisposableGuest,
        ctx: &'a Context<'a>,
        pending: &'a RefCell<Option<Child>>,
    ) -> Self {
        Self {
            guest,
            ctx,
            pending,
            end: Instant::now() + Duration::from_millis(3500),
        }
    }
    pub fn check(&self) -> Result<()> {
        self.guest.check()?;
        if self.ctx.cancelled() {
            return Err(Failure::Cancelled);
        }
        if Instant::now() >= self.end {
            return Err(Failure::Timeout);
        }
        Ok(())
    }
    pub fn run(&self, program: &'static str, args: &[&str]) -> Result<String> {
        self.check()?;
        let until = self.end.min(Instant::now() + Duration::from_millis(1200));
        execute(self.pending, program, args, || {
            if Instant::now() >= until {
                Err(Failure::Timeout)
            } else if self.ctx.cancelled() {
                Err(Failure::Cancelled)
            } else {
                Ok(())
            }
        })
    }
}

// These fixed tools exec in place. Drain stdout without a reader thread or
// unbounded wait on a pipe. No shell, inherited stdin, PATH lookup or locale.
fn execute(
    pending: &RefCell<Option<Child>>,
    program: &'static str,
    args: &[&str],
    check: impl Fn() -> Result<()>,
) -> Result<String> {
    // Refuse further launches until an unusually slow SIGKILL is reaped.
    // Keep at most one such child per route, including on cancellation.
    let mut slot = pending.borrow_mut();
    if let Some(previous) = slot.as_mut() {
        if previous.try_wait()?.is_none() {
            return Err(Failure::Busy);
        }
        *slot = None;
    }
    let (mut reader, writer) = UnixStream::pair()?;
    reader.set_nonblocking(true)?;
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .stderr(Stdio::null())
        .args(args);
    check()?;
    let mut child = cmd.spawn()?;
    drop(cmd);
    let result = (|| {
        let mut data = Vec::new();
        let mut buf = [0; 4096];
        loop {
            check()?;
            match reader.read(&mut buf) {
                Ok(0) => {
                    if let Some(status) = child.try_wait()? {
                        if !status.success() {
                            return Err(Failure::Command(program, status.code()));
                        }
                        return String::from_utf8(data).map_err(|_| Failure::InvalidReadback);
                    }
                }
                Ok(n) => {
                    if data.len() + n > 65536 {
                        return Err(Failure::TooLarge);
                    }
                    data.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
            thread::sleep(Duration::from_millis(2));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let end = Instant::now() + Duration::from_millis(150);
        while !matches!(child.try_wait(), Ok(Some(_))) {
            if Instant::now() >= end {
                *slot = Some(child);
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_command_authority_from_an_arbitrary_run() {
        assert!(DisposableGuest::verify("ng-lab", "bad").is_err());
    }
    #[test]
    fn bounds_output_and_cancels_the_child() {
        assert_eq!(
            execute(&RefCell::default(), "/usr/bin/yes", &[], || Ok(())),
            Err(Failure::TooLarge)
        );
        let end = Instant::now() + Duration::from_millis(25);
        assert_eq!(
            execute(&RefCell::default(), "/usr/bin/sleep", &["10"], || {
                if Instant::now() < end {
                    Ok(())
                } else {
                    Err(Failure::Timeout)
                }
            }),
            Err(Failure::Timeout)
        );
        assert!(end.elapsed() < Duration::from_secs(2));
    }
}
