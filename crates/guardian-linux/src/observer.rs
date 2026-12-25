//! Point-in-time evidence for the managed process alone.
use crate::{
    ManagedEngine, Observation, Presence, RegistryError, ResourceId, ResourceInventory,
    ResourceKind, ResourceOwner, Source,
};
use guardian::adapters::{Kind, Work};
use std::{
    fs, io,
    process::{self, ExitStatus},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    pub id: ResourceId,
    pub owner: ResourceOwner,
    pub pid: u32,
    /// Linux start time in ticks since boot. May be absent on early exit.
    pub start_ticks: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessState {
    Running,
    Exited(ExitStatus),
    Unavailable(io::ErrorKind),
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessSample {
    pub identity: ProcessIdentity,
    pub state: ProcessState,
    pub observation: Observation,
}

// Field 2 (comm) can contain whitespace, ')' and non-UTF8 bytes.
// Parse only the numeric PID, parent PID and start time (fields 1, 4, 22).
fn birth(stat: &[u8], pid: u32, parent: u32) -> Option<u64> {
    let (ppid, ticks) = task_birth(stat, pid)?;
    (ppid == parent).then_some(ticks)
}

pub(crate) fn task_birth(stat: &[u8], pid: u32) -> Option<(u32, u64)> {
    let open = stat.iter().position(|b| *b == b'(')?;
    let close = stat.iter().rposition(|b| *b == b')')?;
    if close <= open
        || std::str::from_utf8(&stat[..open])
            .ok()?
            .trim()
            .parse::<u32>()
            .ok()?
            != pid
    {
        return None;
    }
    let mut fields = std::str::from_utf8(&stat[close + 1..])
        .ok()?
        .split_ascii_whitespace();
    if !matches!(fields.next()?, "R" | "S" | "D" | "I") {
        return None;
    }
    let parent = fields.next()?.parse().ok()?;
    Some((parent, fields.nth(17)?.parse().ok()?))
}

fn classify(
    status: io::Result<Option<ExitStatus>>,
    ticks: io::Result<Option<u64>>,
    known: &mut Option<u64>,
) -> ProcessState {
    match status {
        Err(e) => ProcessState::Unavailable(e.kind()),
        Ok(Some(status)) => ProcessState::Exited(status),
        Ok(None) => match ticks {
            Err(e) => ProcessState::Unavailable(e.kind()),
            Ok(Some(start)) if *known.get_or_insert(start) == start => ProcessState::Running,
            _ => ProcessState::Unverified,
        },
    }
}

impl ManagedEngine {
    /// No blocking wait, signal or search. The second try_wait covers exit
    /// during procfs access. Never read procfs after reaping the child.
    pub fn poll(&mut self) -> ProcessState {
        match self.child.try_wait() {
            Ok(Some(exit)) => ProcessState::Exited(exit),
            Err(error) => ProcessState::Unavailable(error.kind()),
            Ok(None) => {
                let pid = self.pid();
                let ticks = fs::read(format!("/proc/{pid}/stat"))
                    .map(|bytes| birth(&bytes, pid, process::id()));
                classify(self.child.try_wait(), ticks, &mut self.start_ticks)
            }
        }
    }

    pub fn observe(
        &mut self,
        inventory: &ResourceInventory,
        work: Work,
        now: u64,
    ) -> Result<ProcessSample, RegistryError> {
        self.check(inventory, work, now)?;
        let state = self.poll();
        let identity = ProcessIdentity {
            id: self.id,
            owner: self.owner,
            pid: self.pid(),
            start_ticks: self.start_ticks,
        };
        Ok(ProcessSample {
            identity,
            state,
            observation: reading(identity, work, state),
        })
    }
}

fn reading(identity: ProcessIdentity, work: Work, state: ProcessState) -> Observation {
    let presence = match state {
        ProcessState::Running => Presence::Present,
        ProcessState::Exited(_) => Presence::Absent,
        _ => Presence::Unknown,
    };
    Observation {
        id: identity.id,
        kind: ResourceKind::Route(Kind::Engine),
        work,
        owner: (state != ProcessState::Unverified).then_some(identity.owner),
        source: Source::Readback,
        complete: presence != Presence::Unknown,
        presence,
        guard: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn command_bytes_do_not_shift_the_birth_field() {
        let mut raw = b"41 (a\xff )\n (b) S 88 ".to_vec();
        raw.extend_from_slice("0 ".repeat(17).as_bytes());
        raw.extend_from_slice(b"9876 55");
        assert_eq!(birth(&raw, 41, 88), Some(9876));
        assert_eq!(birth(&raw, 41, 89), None);
        assert_eq!(birth(&raw, 42, 88), None);
        for truncated in [&b""[..], b"41 (unterminated", b"41 () S 88 0"] {
            assert_eq!(birth(truncated, 41, 88), None);
        }
    }

    #[test]
    fn errors_and_reused_pid_do_not_establish_exit_or_replace_birth() {
        let mut known = Some(77);
        assert_eq!(
            classify(Ok(None), Ok(Some(78)), &mut known),
            ProcessState::Unverified
        );
        assert_eq!(known, Some(77));
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            assert_eq!(
                classify(Err(kind.into()), Ok(Some(77)), &mut known),
                ProcessState::Unavailable(kind)
            );
            assert_eq!(
                classify(Ok(None), Err(kind.into()), &mut known),
                ProcessState::Unavailable(kind)
            );
        }
    }

    #[test]
    fn uncertain_samples_cannot_confirm_presence_or_absence() {
        use guardian::{domain::Operation, runtime::Coordinator, scenario};
        let mut instance = Coordinator::deferred(scenario::profile())
            .unwrap()
            .state(scenario::A)
            .unwrap()
            .instance;
        instance.generation = 1;
        let work = Work {
            instance,
            operation: Operation::Inspect,
            sequence: 1,
            revision: 1,
            deadline: 10,
            binding: None,
            lease: None,
            target: None,
        };
        for (state, outcome) in [
            (ProcessState::Unverified, crate::Outcome::UnknownOwner),
            (
                ProcessState::Unavailable(io::ErrorKind::NotFound),
                crate::Outcome::Incomplete,
            ),
        ] {
            let mut inv = ResourceInventory::default();
            let id = inv.next_id().unwrap();
            let owner = ResourceOwner::route(instance);
            inv.register(id, ResourceKind::Route(Kind::Engine), owner)
                .unwrap();
            inv.begin(id, work, 0).unwrap();
            let obs = reading(
                ProcessIdentity {
                    id,
                    owner,
                    pid: 42,
                    start_ticks: None,
                },
                work,
                state,
            );
            assert_eq!(obs.presence, Presence::Unknown);
            assert!(!obs.complete);
            assert_eq!(inv.apply(&obs, 0).outcome, outcome);
            let record = inv.get(id).unwrap();
            assert!(record.debt && record.confirmed.is_none() && record.guard.is_none());
        }
    }
}
