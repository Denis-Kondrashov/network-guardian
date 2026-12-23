//! Only the original, exclusively owned Child can be controlled. No PID adoption.
use crate::{
    Lifecycle, RegistryError, ResourceId, ResourceInventory, ResourceKind, ResourceOwner,
    ResourceRecord,
};
use guardian::{
    adapters::{Kind, Work},
    domain::Operation,
};
use std::{
    io,
    process::{Child, Command, ExitStatus, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

#[derive(Debug)]
pub enum LaunchError {
    Registry(RegistryError),
    Spawn(io::Error),
}

#[derive(Debug)]
pub struct ManagedEngine {
    pub(crate) child: Child,
    launch: Arc<u32>,
    pub(crate) id: ResourceId,
    pub(crate) owner: ResourceOwner,
    pub(crate) start_ticks: Option<u64>,
}

fn pending(
    inv: &ResourceInventory,
    id: ResourceId,
    work: Work,
    now: u64,
) -> Result<&ResourceRecord, RegistryError> {
    let record = inv.get(id).ok_or(RegistryError::UnknownResource)?;
    if record.kind != ResourceKind::Route(Kind::Engine) || work.binding.is_some() {
        return Err(RegistryError::InvalidScope);
    }
    if record.lifecycle != Lifecycle::Pending
        || record.work != Some(work)
        || inv.superseded(record.kind, work)
    {
        return Err(RegistryError::Stale);
    }
    if u128::from(now) >= work.deadline {
        return Err(RegistryError::Expired);
    }
    Ok(record)
}

impl ManagedEngine {
    /// Run a trusted engine command for a registered, pending Start. The
    /// child must support shutdown on stdin EOF. Never accepts an existing PID.
    pub fn spawn(
        inventory: &mut ResourceInventory,
        id: ResourceId,
        work: Work,
        now: u64,
        command: &mut Command,
    ) -> Result<Self, LaunchError> {
        use LaunchError::Registry;
        let record = pending(inventory, id, work, now).map_err(Registry)?;
        let owner = record.owner;
        if work.operation != Operation::Start || record.owner != ResourceOwner::route(work.instance)
        {
            return Err(Registry(RegistryError::InvalidScope));
        }
        if record.launch.is_some() {
            return Err(Registry(RegistryError::InUse));
        }
        let engine = match Self::launch(id, owner, command, Stdio::null()) {
            Ok(child) => child,
            Err(error) => {
                inventory.mark_lost(id, work).map_err(Registry)?;
                return Err(LaunchError::Spawn(error));
            }
        };
        engine.bind(inventory, work).map_err(Registry)?;
        Ok(engine)
    }

    // The supervisor executes only the spawn on a worker, outside the
    // dispatcher. The returned Child is always owned, even on cancellation.
    pub(crate) fn launch(
        id: ResourceId,
        owner: ResourceOwner,
        command: &mut Command,
        stdout: Stdio,
    ) -> io::Result<Self> {
        let child = command
            .stdin(Stdio::piped())
            .stdout(stdout)
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self {
            launch: Arc::new(child.id()),
            child,
            id,
            owner,
            start_ticks: None,
        })
    }

    pub(crate) fn bind(
        &self,
        inventory: &mut ResourceInventory,
        work: Work,
    ) -> Result<(), RegistryError> {
        let record = inventory
            .records
            .get_mut(&self.id)
            .ok_or(RegistryError::UnknownResource)?;
        if record.owner != self.owner
            || record.work != Some(work)
            || record.lifecycle != Lifecycle::Pending
            || work.operation != Operation::Start
            || record.kind != ResourceKind::Route(Kind::Engine)
            || record.launch.is_some()
        {
            return Err(RegistryError::IdentityConflict);
        }
        record.launch = Some(Arc::clone(&self.launch));
        Ok(())
    }

    pub fn id(&self) -> ResourceId {
        self.id
    }
    pub fn owner(&self) -> ResourceOwner {
        self.owner
    }
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn check(
        &self,
        inv: &ResourceInventory,
        work: Work,
        now: u64,
    ) -> Result<(), RegistryError> {
        let r = pending(inv, self.id, work, now)?;
        if self.owner != r.owner
            || !r
                .launch
                .as_ref()
                .is_some_and(|launch| Arc::ptr_eq(launch, &self.launch) && **launch == self.pid())
        {
            return Err(RegistryError::OwnerConflict);
        }
        Ok(())
    }

    /// Closing our private pipe requests a cooperative exit, not confirmation.
    pub fn request_exit(
        &mut self,
        inv: &ResourceInventory,
        work: Work,
        now: u64,
    ) -> Result<(), RegistryError> {
        self.check(inv, work, now)?;
        if work.operation != Operation::Stop {
            return Err(RegistryError::Unsupported);
        }
        if inv.get(self.id).is_some_and(|r| r.users().next().is_some()) {
            return Err(RegistryError::InUse);
        }
        self.child.stdin.take();
        Ok(())
    }

    pub fn wait_for_exit(&mut self, limit: Duration) -> io::Result<ExitStatus> {
        let start = Instant::now();
        let mut delay = Duration::from_millis(2);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            let remaining = limit.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(delay.min(remaining));
            delay = (delay * 2).min(Duration::from_millis(40));
        }
    }
}

impl Drop for ManagedEngine {
    fn drop(&mut self) {
        self.child.stdin.take();
        // Only escalate a timeout. A failed status read is not authority
        // to signal a possibly reused process number.
        if self
            .wait_for_exit(Duration::from_millis(250))
            .is_err_and(|e| e.kind() == io::ErrorKind::TimedOut)
            && matches!(self.child.try_wait(), Ok(None))
        {
            let _ = self.child.kill();
            let _ = self.wait_for_exit(Duration::from_secs(2));
        }
    }
}
