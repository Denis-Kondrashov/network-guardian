//! Only the delegated leaf is enumerated. Reading a PID never adopts it.
use super::*;
use crate::observer::task_birth;
use std::{
    io::Read,
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_TASKS: usize = 128;
static SERIAL: AtomicU64 = AtomicU64::new(1);

pub(super) fn identity(path: impl AsRef<Path>) -> Result<KernelId> {
    let m = fs::metadata(path)?;
    Ok((m.dev(), m.ino()))
}

fn read(path: impl AsRef<Path>) -> Result<String> {
    let mut buf = String::new();
    File::open(path)?.take(16385).read_to_string(&mut buf)?;
    if buf.len() > 16384 {
        return Err(GroupError::Limit);
    }
    Ok(buf)
}

fn population(events: &str) -> Result<bool> {
    let mut values = events
        .lines()
        .filter_map(|line| line.strip_prefix("populated "));
    match (values.next(), values.next()) {
        (Some("0"), None) => Ok(false),
        (Some("1"), None) => Ok(true),
        _ => Err(GroupError::Unknown),
    }
}

fn parse_members(procs: &str, events: &str) -> Result<BTreeSet<u32>> {
    let mut set = BTreeSet::new();
    for line in procs.lines() {
        let pid = line.parse::<u32>().map_err(|_| GroupError::Unknown)?;
        if pid == 0 || !set.insert(pid) {
            return Err(GroupError::Unknown);
        }
        if set.len() > MAX_TASKS {
            return Err(GroupError::Limit);
        }
    }
    if population(events)? == set.is_empty() {
        return Err(GroupError::Unknown);
    }
    Ok(set)
}

pub(super) fn scope(guest: &DisposableGuest) -> Result<String> {
    guest.check()?;
    let name = format!("/system.slice/ngtree-{}.service", guest.run);
    let mut mounts = String::new();
    File::open("/proc/self/mountinfo")?
        .take(524288)
        .read_to_string(&mut mounts)?;
    if !mounts
        .lines()
        .any(|l| l.split_whitespace().nth(4) == Some("/sys/fs/cgroup") && l.contains(" - cgroup2 "))
        || read("/proc/self/cgroup")?.trim() != format!("0::{name}")
        || read(format!("/sys/fs/cgroup{name}/cgroup.type"))?.trim() != "domain"
    {
        return Err(GroupError::Scope);
    }
    Ok(name)
}

pub(super) struct Leaf {
    pub name: String,
    pub id: KernelId,
    handle: File,
}

impl Leaf {
    pub fn create(guest: &DisposableGuest, pid: u32) -> Result<Self> {
        let name = format!("{}/ng-{pid}", scope(guest)?);
        let path = format!("/sys/fs/cgroup{name}");
        fs::create_dir(&path)?;
        let handle = File::open(&path)?;
        let id = identity(&path)?;
        let leaf = Self { name, id, handle };
        if !leaf.members()?.is_empty() {
            return Err(GroupError::Busy);
        }
        Ok(leaf)
    }
    fn path(&self) -> PathBuf {
        PathBuf::from(format!("/sys/fs/cgroup{}", self.name))
    }
    fn check(&self) -> Result<()> {
        let m = self.handle.metadata()?;
        if (m.dev(), m.ino()) != self.id || identity(self.path())? != self.id {
            return Err(GroupError::Conflict);
        }
        Ok(())
    }
    pub fn members(&self) -> Result<BTreeSet<u32>> {
        self.check()?;
        let path = self.path();
        if fs::read_dir(&path)?.any(|e| e.and_then(|d| d.file_type()).map_or(true, |t| t.is_dir()))
        {
            return Err(GroupError::Unknown);
        }
        let procs = read(path.join("cgroup.procs"))?;
        let events = read(path.join("cgroup.events"))?;
        let pids = parse_members(&procs, &events)?;
        self.check()?;
        Ok(pids)
    }
    pub fn remove(&self, guest: &DisposableGuest) -> Result<()> {
        if !self.name.starts_with(&format!("{}/ng-", scope(guest)?)) {
            return Err(GroupError::Scope);
        }
        if !self.members()?.is_empty() {
            return Err(GroupError::Busy);
        }
        self.check()?;
        fs::remove_dir(self.path())?;
        match fs::symlink_metadata(self.path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(GroupError::Cleanup),
        }
    }
}

pub(super) struct Task {
    pub id: ProcessId,
    pub executable: KernelId,
    pub registered: bool,
    pin: File,
    stat: File,
}

impl Task {
    fn directory(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.pin.as_raw_fd()))
    }

    pub fn capture(pid: u32, parent: u32, leaf: &Leaf, exe: KernelId) -> Result<Self> {
        let pin = File::open(format!("/proc/{pid}"))?;
        let dir = PathBuf::from(format!("/proc/self/fd/{}", pin.as_raw_fd()));
        let stat = File::open(dir.join("stat"))?;
        let (ppid, launch) =
            task_birth(read(dir.join("stat"))?.as_bytes(), pid).ok_or(GroupError::Unknown)?;
        if parent != ppid
            || launch == 0
            || identity(dir.join("exe"))? != exe
            || read(dir.join("cgroup"))?.trim() != format!("0::{}", leaf.name)
        {
            return Err(GroupError::Conflict);
        }
        let generation = SERIAL
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .map_err(|_| GroupError::Limit)?;
        Ok(Self {
            id: ProcessId {
                pid,
                launch,
                generation,
            },
            pin,
            stat,
            executable: exe,
            registered: false,
        })
    }

    pub fn verify(&self, leaf: &Leaf, net: Option<KernelId>) -> Result<()> {
        let dir = self.directory();
        let pid = self.id.pid;
        if identity(&dir)? != identity(format!("/proc/{pid}"))?
            || read(dir.join("cgroup"))?.trim() != format!("0::{}", leaf.name)
            || identity(dir.join("exe"))? != self.executable
        {
            return Err(GroupError::Conflict);
        }
        if let Some(net) = net {
            if identity(dir.join("ns/net"))? != net || !unprivileged(&read(dir.join("status"))?) {
                return Err(GroupError::Conflict);
            }
        }
        let (_, start) =
            task_birth(read(dir.join("stat"))?.as_bytes(), pid).ok_or(GroupError::Unknown)?;
        if start != self.id.launch {
            return Err(GroupError::Conflict);
        }
        Ok(())
    }
    pub fn exited(&self) -> Result<bool> {
        // Read the *open* procfs file. Only ESRCH on this particular task
        // or its terminal state corroborates absence from both leaf reads.
        const ESRCH: i32 = 3;
        let mut buf = [0; 4096];
        match self.stat.read_at(&mut buf, 0) {
            Ok(n) => {
                let raw = std::str::from_utf8(&buf[..n]).map_err(|_| GroupError::Unknown)?;
                let (_, rest) = raw.rsplit_once(')').ok_or(GroupError::Unknown)?;
                let mut fields = rest.split_whitespace();
                let terminal = matches!(fields.next(), Some("Z" | "X"));
                if fields.nth(18).and_then(|v| v.parse().ok()) != Some(self.id.launch) {
                    return Err(GroupError::Conflict);
                }
                Ok(terminal)
            }
            Err(e) if e.raw_os_error() == Some(ESRCH) => Ok(true),
            Err(e) => Err(e.into()),
        }
    }
}

pub(super) fn unprivileged(status: &str) -> bool {
    let field = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
    };
    ["Uid:", "Gid:"]
        .iter()
        .all(|k| field(k).is_some_and(|s| s.split_whitespace().eq(["61001"; 4])))
        && field("Groups:") == Some("")
        && field("NoNewPrivs:") == Some("1")
        && ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
            .iter()
            .all(|k| field(k).is_some_and(|s| u64::from_str_radix(s, 16) == Ok(0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_requires_unambiguous_population() {
        assert!(parse_members("", "populated 0\nfrozen 0")
            .unwrap()
            .is_empty());
        for events in ["", "populated 1", "populated 0\npopulated 1", "populated x"] {
            assert!(parse_members("", events).is_err());
        }
    }
    #[test]
    fn incomplete_or_conflicting_membership_is_unknown() {
        for tasks in ["5\n5\n", "5\nbad", "0"] {
            assert!(parse_members(tasks, "populated 1").is_err());
        }
        assert!(parse_members("7", "populated 0").is_err());
        assert_eq!(
            parse_members("7\n9", "populated 1").unwrap(),
            BTreeSet::from([7, 9])
        );
    }
    #[test]
    fn membership_collection_has_a_bound() {
        let rows = (1..=MAX_TASKS + 1)
            .map(|i| format!("{i}\n"))
            .collect::<String>();
        assert_eq!(parse_members(&rows, "populated 1"), Err(GroupError::Limit));
    }
    #[test]
    fn missing_or_surviving_privilege_blocks_readiness() {
        let status="Uid: 61001 61001 61001 61001\nGid: 61001 61001 61001 61001\nGroups:\nNoNewPrivs: 1\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0";
        assert!(unprivileged(status));
        for s in [
            status.replace("CapAmb: 0", ""),
            status.replace("CapEff: 0", "CapEff: 1"),
            status.replace("Groups:", "Groups: 1"),
        ] {
            assert!(!unprivileged(&s));
        }
    }
}
