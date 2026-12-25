//! Controlled trees in a dedicated, delegated cgroup v2 subtree.
//! No PID adoption, transport or general-purpose program launcher.
mod barrier;
pub mod helper;
mod membership;

use crate::guard_backend::{DisposableGuest, GuardReports, Report};
use guardian::{
    adapters::Work,
    domain::{App, Error, Group, Instance, Operation, Origin, ProcessId, RouteId},
    guard::{Binding, GuardState},
    runtime::{Service, ServiceClient},
};
use membership::{identity, Leaf, Task};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, net::UnixStream},
    },
    process::{Child, ExitStatus},
    thread,
    time::{Duration, Instant},
};

pub type KernelId = (u64, u64);
pub type Result<T> = std::result::Result<T, GroupError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupError {
    Guard(crate::guard_backend::Failure),
    Runtime(Error),
    Io(io::ErrorKind),
    Scope,
    Conflict,
    Stale,
    Unknown,
    Busy,
    Cancelled,
    EarlyExit,
    Timeout,
    Limit,
    Protocol,
    Cleanup,
    WrongPhase,
}
impl From<io::Error> for GroupError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}
impl From<Error> for GroupError {
    fn from(e: Error) -> Self {
        Self::Runtime(e)
    }
}
impl From<crate::guard_backend::Failure> for GroupError {
    fn from(e: crate::guard_backend::Failure) -> Self {
        Self::Guard(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupPhase {
    Reserved,
    AwaitingGuard,
    Starting,
    Running,
    Descendants,
    Empty,
    Unknown,
    CleanupPending,
    Cleaned,
    CleanupIncomplete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSnapshot {
    pub phase: GroupPhase,
    pub binding: Binding,
    pub instance: Instance,
    pub cgroup: KernelId,
    pub network: Option<KernelId>,
    pub work: Option<Work>,
    /// None if the launch instruction may have been delivered without an ACK.
    pub started: Option<bool>,
    pub root_exit: Option<ExitStatus>,
    /// None means no complete membership evidence for this snapshot.
    pub members: Option<Vec<(ProcessId, KernelId)>>,
    pub guard_debt: bool,
    pub cleanup_requested: bool,
}

impl GroupSnapshot {
    pub fn descendants(&self) -> Option<usize> {
        Some(
            self.members
                .as_ref()?
                .iter()
                .filter(|(id, _)| Group::Tree(*id) != self.binding.group)
                .count(),
        )
    }
    pub fn can_cleanup(&self) -> bool {
        self.phase == GroupPhase::Empty
            && self.root_exit.is_some()
            && self.members.as_ref().is_some_and(Vec::is_empty)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Helpers {
    pub apps: [App; 2],
    pub files: [KernelId; 2],
}

pub struct ManagedProcessGroup {
    guest: DisposableGuest,
    service: ServiceClient,
    helpers: Option<Helpers>,
    reports: GuardReports,
    app: App,
    leaf: Leaf,
    root: Child,
    lanes: Vec<UnixStream>,
    // Slots correspond to the bounded test helper protocol, not the
    // topology of the kernel membership observer.
    tasks: Vec<Option<Task>>,
    snapshot: GroupSnapshot,
    guard_requested: bool,
    entered: bool,
    removed: bool,
}

fn reap(child: &mut Child) -> Result<ExitStatus> {
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= until {
            return Err(GroupError::Timeout);
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn exchange(lane: &mut UnixStream, cmd: u8, expected: u8) -> Result<()> {
    lane.write_all(&[cmd])?;
    let mut buf = [0];
    lane.read_exact(&mut buf)?;
    if buf[0] != expected {
        return Err(GroupError::Protocol);
    }
    Ok(())
}

fn phase(root_exited: bool, root_present: bool, count: usize, started: bool) -> Result<GroupPhase> {
    if root_exited == root_present || (!root_exited && count == 0) {
        return Err(GroupError::Unknown);
    }
    Ok(if count == 0 {
        GroupPhase::Empty
    } else if root_exited {
        GroupPhase::Descendants
    } else if started {
        GroupPhase::Running
    } else {
        GroupPhase::Reserved
    })
}

impl ManagedProcessGroup {
    /// Reserve a real Child. Until launch it can only join its own leaf,
    /// wait for the namespace descriptor or exit.
    pub fn prepare(
        guest: DisposableGuest,
        service: &Service,
        reports: GuardReports,
        route: RouteId,
        app: App,
        generation: u64,
    ) -> Result<Self> {
        Self::reserve(guest, service, reports, route, app, generation, None)
    }

    pub(crate) fn reserve(
        guest: DisposableGuest,
        service: &Service,
        reports: GuardReports,
        route: RouteId,
        app: App,
        generation: u64,
        helpers: Option<Helpers>,
    ) -> Result<Self> {
        if let Some(h) = helpers {
            if !h.apps.contains(&app) || helper::verify_files(&guest)? != h.files {
                return Err(GroupError::Conflict);
            }
        }
        if generation == 0 {
            return Err(GroupError::Stale);
        }
        let instance = service.state(route)?.instance;
        if !reports.admit_tree(route) {
            return Err(GroupError::Limit);
        }
        let (mut root, mut lanes) = helper::bootstrap(&guest)?;
        let leaf = match Leaf::create(&guest, root.id()) {
            Ok(l) => l,
            Err(e) => {
                drop(lanes);
                let _ = reap(&mut root);
                return Err(e);
            }
        };
        let setup = (|| {
            exchange(&mut lanes[0], b'J', b'J')?;
            let task = Task::capture(
                root.id(),
                std::process::id(),
                &leaf,
                identity(helper::folder(&guest).join("tree_probe"))?,
            )?;
            task.verify(&leaf, None)?;
            if leaf.members()? != BTreeSet::from([root.id()]) || root.try_wait()?.is_some() {
                return Err(GroupError::EarlyExit);
            }
            Ok(task)
        })();
        let task = match setup {
            Ok(t) => t,
            Err(e) => {
                drop(lanes);
                reap(&mut root)?;
                leaf.remove(&guest)?;
                return Err(e);
            }
        };
        let snapshot = GroupSnapshot {
            phase: GroupPhase::Reserved,
            binding: Binding {
                group: Group::Tree(task.id),
                generation,
            },
            instance,
            cgroup: leaf.id,
            network: None,
            work: None,
            root_exit: None,
            started: Some(false),
            members: Some(vec![(task.id, task.executable)]),
            guard_debt: false,
            cleanup_requested: false,
        };
        Ok(Self {
            guest,
            service: service.client(),
            helpers,
            reports,
            app,
            leaf,
            root,
            lanes,
            tasks: vec![Some(task)],
            snapshot,
            guard_requested: false,
            entered: false,
            removed: false,
        })
    }

    /// Last observation. Use observe() for a new membership readback.
    pub fn status(&self) -> &GroupSnapshot {
        &self.snapshot
    }

    /// Obtain a barrier for the actual root, then enter by pinned descriptor.
    pub fn arm(&mut self) -> Result<()> {
        if self.snapshot.cleanup_requested
            || self.snapshot.phase != GroupPhase::Reserved
            || self.guard_requested
        {
            return Err(GroupError::WrongPhase);
        }
        self.snapshot.phase = GroupPhase::AwaitingGuard;
        let result = self.arm_inner();
        if result.is_err() {
            // No retries after an ambiguous acknowledgement or failed reservation.
            self.snapshot.cleanup_requested = true;
            self.unknown();
        }
        result
    }

    fn arm_inner(&mut self) -> Result<()> {
        if self.root.try_wait()?.is_some() {
            return Err(GroupError::EarlyExit);
        }
        self.scan()?;
        let task = self.tasks[0].as_mut().ok_or(GroupError::EarlyExit)?;
        self.service
            .register_tree_root(task.id, self.app, self.snapshot.instance.route)?;
        task.registered = true;
        let pin = self.confirm(Operation::Guard)?;
        self.snapshot.phase = GroupPhase::Starting;
        let leaf = self.helpers.is_some_and(|h| h.apps[1] == self.app);
        if let Some(h) = self.helpers {
            if helper::verify_files(&self.guest)? != h.files {
                return Err(GroupError::Conflict);
            }
            self.tasks[0]
                .as_mut()
                .ok_or(GroupError::EarlyExit)?
                .executable = h.files[usize::from(leaf)];
        }
        self.lanes[0].write_all(if leaf { b"L" } else { b"E" })?;
        self.lanes[0].write_all(&std::process::id().to_be_bytes())?;
        self.lanes[0].write_all(&pin.as_raw_fd().to_be_bytes())?;
        self.ready(0)?;
        self.entered = true;
        self.scan()?;
        if self.snapshot.phase != GroupPhase::Starting {
            return Err(GroupError::EarlyExit);
        }
        Ok(())
    }

    /// No workload instruction before a fresh readback after privilege drop.
    pub fn launch(&mut self, expected: Work) -> Result<()> {
        if self.snapshot.cleanup_requested
            || !self.entered
            || self.snapshot.started != Some(false)
            || self.snapshot.phase != GroupPhase::Starting
        {
            return Err(GroupError::WrongPhase);
        }
        let result = (|| {
            if self.snapshot.work != Some(expected) {
                return Err(GroupError::Stale);
            }
            self.check_current()?;
            self.confirm(Operation::Inspect)?;
            self.scan()?;
            if self.snapshot.phase != GroupPhase::Starting {
                return Err(GroupError::EarlyExit);
            }
            self.check_current()?;
            self.snapshot.started = None;
            exchange(&mut self.lanes[0], b'P', b'P')?;
            self.snapshot.started = Some(true);
            self.observe().map(|_| ())
        })();
        if result.is_err() {
            // No retries after an ambiguous acknowledgement or failed reservation.
            self.snapshot.cleanup_requested = true;
            self.unknown();
        }
        result
    }

    fn ready(&mut self, slot: usize) -> Result<()> {
        let mut byte = [0];
        self.lanes[slot].read_exact(&mut byte)?;
        if byte != *b"R" {
            return Err(GroupError::Protocol);
        }
        Ok(())
    }

    fn slot(&self, id: ProcessId) -> Result<usize> {
        self.tasks
            .iter()
            .position(|t| t.as_ref().is_some_and(|t| t.id == id))
            .ok_or(GroupError::Stale)
    }

    pub(crate) fn inspect_path(&mut self) -> Result<()> {
        if self.snapshot.started != Some(true) || self.snapshot.cleanup_requested {
            return Err(GroupError::WrongPhase);
        }
        self.confirm(Operation::Inspect)?;
        self.observe()?;
        if !matches!(
            self.snapshot.phase,
            GroupPhase::Running | GroupPhase::Descendants
        ) {
            return Err(GroupError::WrongPhase);
        }
        self.check_current()
    }

    fn message<const N: usize>(&mut self, member: ProcessId, cmd: u8) -> Result<[u8; N]> {
        self.scan()?;
        self.check_current()?;
        if self.snapshot.started != Some(true) || self.snapshot.cleanup_requested {
            return Err(GroupError::WrongPhase);
        }
        let slot = self.slot(member)?;
        let lane = &mut self.lanes[slot];
        let mut bytes = [0; N];
        if let Err(e) = lane
            .write_all(&[cmd])
            .and_then(|_| lane.read_exact(&mut bytes))
        {
            self.snapshot.cleanup_requested = true;
            self.unknown();
            return Err(e.into());
        }
        Ok(bytes)
    }

    pub(crate) fn payload(&mut self, member: ProcessId) -> Result<[u8; 12]> {
        let frame: [u8; 12] = self.message(member, b'M')?;
        if frame[..4] != member.pid.to_be_bytes() || frame[4..] == [0; 8] {
            return Err(GroupError::Protocol);
        }
        Ok(frame)
    }

    pub(crate) fn direct_probe(&mut self, member: ProcessId) -> Result<i32> {
        self.inspect_path()?;
        Ok(i32::from_be_bytes(self.message(member, b'D')?))
    }

    pub fn spawn_descendant(&mut self, parent: ProcessId) -> Result<ProcessId> {
        if self.snapshot.started != Some(true) || self.snapshot.cleanup_requested {
            return Err(GroupError::WrongPhase);
        }
        let lane = self.slot(parent)?;
        let next = self.tasks.len();
        if next >= self.lanes.len() || lane + 1 != next {
            return Err(GroupError::Limit);
        }
        let result = (|| {
            self.confirm(Operation::Inspect)?;
            self.observe()?;
            self.check_current()?;
            self.slot(parent)?;
            self.verify_helpers()?;
            self.lanes[lane].write_all(b"S")?;
            let mut pid = [0; 4];
            self.lanes[lane].read_exact(&mut pid)?;
            self.ready(next)?;
            let task = Task::capture(
                u32::from_be_bytes(pid),
                parent.pid,
                &self.leaf,
                identity(helper::folder(&self.guest).join("tree_probe"))?,
            )?;
            task.verify(&self.leaf, self.snapshot.network)?;
            let id = task.id;
            self.tasks.push(Some(task));
            let app = self.helpers.map_or(self.app, |h| h.apps[0]);
            self.service.register(id, app, Origin::Child(parent))?;
            self.tasks[next]
                .as_mut()
                .ok_or(GroupError::Unknown)?
                .registered = true;
            self.observe()?;
            self.check_current()?;
            self.slot(id)?;
            exchange(&mut self.lanes[next], b'P', b'P')?;
            Ok(id)
        })();
        if result.is_err() {
            // No retries after an ambiguous acknowledgement or failed reservation.
            self.snapshot.cleanup_requested = true;
            self.unknown();
        }
        result
    }

    fn verify_helpers(&self) -> Result<()> {
        if let Some(h) = self.helpers {
            if helper::verify_files(&self.guest)? != h.files {
                return Err(GroupError::Conflict);
            }
        }
        Ok(())
    }

    pub fn exec_descendant(&mut self, id: ProcessId) -> Result<()> {
        if self.snapshot.started != Some(true)
            || self.snapshot.cleanup_requested
            || self.slot(id)? != 1
            || self.tasks.len() != 2
        {
            return Err(GroupError::WrongPhase);
        }
        self.verify_helpers()?;
        let target = identity(helper::folder(&self.guest).join("tree_leaf"))?;
        if self.tasks[1]
            .as_ref()
            .is_none_or(|t| t.executable == target)
        {
            return Err(GroupError::WrongPhase);
        }
        let result = (|| {
            self.confirm(Operation::Inspect)?;
            self.observe()?;
            self.check_current()?;
            self.slot(id)?;
            exchange(&mut self.lanes[1], b'T', b'T')?;
            let child = self.tasks[1].as_mut().ok_or(GroupError::Stale)?;
            child.executable = target;
            if let Some(h) = self.helpers {
                if target != h.files[1] {
                    return Err(GroupError::Conflict);
                }
                child.verify(&self.leaf, self.snapshot.network)?;
                self.service.exec_tree_child(id, h.apps[1])?;
            }
            self.observe()?;
            self.check_current()?;
            self.slot(id)?;
            exchange(&mut self.lanes[1], b'P', b'P')
        })();
        if result.is_err() {
            // No retries after an ambiguous acknowledgement or failed reservation.
            self.snapshot.cleanup_requested = true;
            self.unknown();
        }
        result
    }

    fn unknown(&mut self) {
        self.snapshot.phase = GroupPhase::Unknown;
        self.snapshot.members = None;
    }

    fn scan(&mut self) -> Result<()> {
        self.guest.check()?;
        self.check_reservation()?;
        if self.entered && !self.snapshot.cleanup_requested {
            self.check_current()?;
        }
        let before = self.leaf.members()?;
        let root_exit = self.root.try_wait()?;
        let mut members = Vec::new();
        let mut gone = Vec::new();
        for (index, task) in self.tasks.iter().enumerate() {
            let Some(t) = task else { continue };
            if before.contains(&t.id.pid) {
                t.verify(
                    &self.leaf,
                    if self.entered {
                        self.snapshot.network
                    } else {
                        None
                    },
                )?;
                if t.registered {
                    let (app, group, route) = self.service.tree_member(t.id)?;
                    if group != self.snapshot.binding.group || route != self.snapshot.instance.route
                    {
                        return Err(GroupError::Conflict);
                    }
                    if let Some(h) = self.helpers.filter(|_| self.entered) {
                        let file = h
                            .files
                            .iter()
                            .position(|&f| f == t.executable)
                            .ok_or(GroupError::Conflict)?;
                        if h.apps[file] != app {
                            return Err(GroupError::Conflict);
                        }
                    }
                }
                if index > 0 && !t.registered && !self.snapshot.cleanup_requested {
                    return Err(GroupError::Unknown);
                }
                members.push((t.id, t.executable));
            } else if (index == 0 && root_exit.is_some()) || (index > 0 && t.exited()?) {
                gone.push((index, t.id, t.registered));
            } else {
                return Err(GroupError::Unknown);
            }
        }
        if before.len() != members.len()
            || before != self.leaf.members()?
            || self.root.try_wait()? != root_exit
        {
            return Err(GroupError::Unknown);
        }
        let state = phase(
            root_exit.is_some(),
            before.contains(&self.root.id()),
            members.len(),
            self.snapshot.started == Some(true),
        )?;
        for (index, id, registered) in gone {
            if registered {
                self.service.exit(id)?;
            }
            self.tasks[index] = None;
        }
        self.check_session()?;
        if self.entered && !self.snapshot.cleanup_requested {
            self.check_current()?;
        }
        self.snapshot.members = Some(members);
        self.snapshot.root_exit = root_exit;
        self.snapshot.phase = if self.snapshot.cleanup_requested && state != GroupPhase::Empty {
            GroupPhase::CleanupPending
        } else if state == GroupPhase::Reserved && self.entered {
            GroupPhase::Starting
        } else {
            state
        };
        Ok(())
    }

    pub fn observe(&mut self) -> Result<GroupSnapshot> {
        if self.removed {
            return Err(GroupError::WrongPhase);
        }
        if let Err(e) = self.scan() {
            self.unknown();
            return Err(e);
        }
        Ok(self.snapshot.clone())
    }

    /// The caller may also use observe after a lost notification.
    pub fn stop_member(&mut self, id: ProcessId) -> Result<GroupSnapshot> {
        let index = self.slot(id)?;
        self.guest.check()?;
        if let Err(error) = self.lanes[index].write_all(b"X") {
            // A helper may already have exited without a protocol reply.
            let snapshot = self.observe()?;
            if self.tasks[index].is_none() {
                return Ok(snapshot);
            }
            return Err(error.into());
        }
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            let error = match self.observe() {
                Ok(snapshot) if self.tasks[index].is_none() => return Ok(snapshot),
                Ok(_) => GroupError::Timeout,
                Err(e) => e,
            };
            if Instant::now() >= until {
                self.unknown();
                return Err(error);
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    pub fn stop(&mut self) -> Result<GroupSnapshot> {
        if self.removed {
            return Ok(self.snapshot.clone());
        }
        self.snapshot.cleanup_requested = true;
        self.stop_all()?;
        Ok(self.snapshot.clone())
    }

    pub fn shutdown(&mut self) -> Result<GroupSnapshot> {
        if self.removed {
            return Ok(self.snapshot.clone());
        }
        self.snapshot.cleanup_requested = true;
        if let Err(e) = self.stop_all() {
            self.snapshot.phase = GroupPhase::CleanupIncomplete;
            return Err(e);
        }
        self.cleanup()
    }

    fn stop_all(&mut self) -> Result<()> {
        self.observe()?;
        for i in 0..self.tasks.len() {
            if let Some(t) = &self.tasks[i] {
                self.stop_member(t.id)?;
            }
        }
        Ok(())
    }

    /// Requests final cleanup, permanently closing admission. Cleaned
    /// describes the owned leaf and name only. See guard_debt separately.
    pub fn cleanup(&mut self) -> Result<GroupSnapshot> {
        if self.removed {
            return Ok(self.snapshot.clone());
        }
        self.snapshot.cleanup_requested = true;
        let result = self.cleanup_inner();
        if result.is_err() && self.snapshot.phase != GroupPhase::CleanupPending {
            self.snapshot.phase = GroupPhase::CleanupIncomplete;
        }
        result
    }
    fn cleanup_inner(&mut self) -> Result<GroupSnapshot> {
        if !self.observe()?.can_cleanup() {
            self.snapshot.phase = GroupPhase::CleanupPending;
            return Err(GroupError::Busy);
        }
        if self.guard_requested {
            self.release()?;
        }
        self.leaf.remove(&self.guest)?;
        self.removed = true;
        self.snapshot.phase = GroupPhase::Cleaned;
        Ok(self.snapshot.clone())
    }
}

impl Drop for ManagedProcessGroup {
    fn drop(&mut self) {
        // Closing the private channels never requests a network-policy change.
        self.lanes.clear();
        let _ = reap(&mut self.root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian::{runtime::Coordinator, scenario::*};
    use std::os::unix::process::ExitStatusExt;

    fn snapshot() -> GroupSnapshot {
        let c = Coordinator::deferred(profile()).unwrap();
        GroupSnapshot {
            phase: GroupPhase::Empty,
            binding: Binding {
                group: Group::Tree(IDE),
                generation: 2,
            },
            instance: c.state(A).unwrap().instance,
            cgroup: (1, 2),
            network: Some((3, 4)),
            work: None,
            started: Some(true),
            root_exit: Some(ExitStatus::from_raw(0)),
            members: Some(vec![]),
            guard_debt: true,
            cleanup_requested: false,
        }
    }

    #[test]
    fn lost_exit_and_conflicting_root_are_not_empty() {
        for (exited, present, count) in [
            (false, false, 0),
            (true, true, 1),
            (false, true, 0),
            (false, false, 2),
        ] {
            assert_eq!(
                phase(exited, present, count, true),
                Err(GroupError::Unknown)
            );
        }
    }
    #[test]
    fn parent_exit_preserves_descendants_without_a_new_group() {
        let mut s = snapshot();
        s.members = Some(vec![(IDE_GIT, (5, 6)), (TERMINAL, (7, 8))]);
        s.phase = phase(true, false, 2, true).unwrap();
        assert_eq!(s.phase, GroupPhase::Descendants);
        assert_eq!(s.descendants(), Some(2));
        assert!(!s.can_cleanup());
        s.phase = GroupPhase::CleanupPending;
        assert!(!s.can_cleanup());
    }
    #[test]
    fn empty_observation_never_proves_network_destruction() {
        let mut s = snapshot();
        assert!(s.can_cleanup() && s.guard_debt);
        s.members = None;
        assert_eq!(s.descendants(), None);
        assert!(!s.can_cleanup());
        s.members = Some(vec![]);
        s.phase = GroupPhase::Unknown;
        assert!(!s.can_cleanup());
        s.phase = GroupPhase::Empty;
        s.root_exit = None;
        assert!(!s.can_cleanup());
    }
    #[test]
    fn reserved_gate_is_distinct_from_an_acknowledged_launch() {
        assert_eq!(phase(false, true, 1, false), Ok(GroupPhase::Reserved));
        assert_eq!(phase(false, true, 1, true), Ok(GroupPhase::Running));
        assert_eq!(phase(true, false, 0, false), Ok(GroupPhase::Empty));
    }
    #[test]
    fn a_late_or_different_ack_cannot_start_work() {
        let (mut local, mut peer) = UnixStream::pair().unwrap();
        local
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        peer.write_all(b"R").unwrap();
        assert_eq!(exchange(&mut local, b'P', b'P'), Err(GroupError::Protocol));
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(
            exchange(&mut local, b'P', b'P'),
            Err(GroupError::Io(io::ErrorKind::UnexpectedEof))
        );
    }
}
