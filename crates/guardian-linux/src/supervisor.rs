//! One serialized dispatcher, one blocking launcher/pipe reader per active
//! engine. No adapter I/O under a shared Runtime lock.
mod slot;
mod watch;

use crate::*;
use guardian::{
    adapters::{Kind, Work},
    domain::{Error, Group, Instance, Operation, RouteId},
    guard::Binding,
    policy::Profile,
    runtime::{EngineRuntime, Intent, Recovery, Timer},
};
use slot::Slot;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
        Arc, Condvar, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use watch::{Update, Watch};

const WATCHDOG: Duration = Duration::from_millis(500);
const STABLE: Duration = Duration::from_secs(guardian::runtime::ENGINE_STABLE_SECS);
pub const EVENT_CAPACITY: usize = 128;

type Factory = Arc<dyn Fn(Instance) -> Command + Send + Sync>;
type Events = Arc<(Mutex<VecDeque<EngineEvent>>, Condvar)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    owner: Instance,
    id: ResourceId,
}

#[derive(Clone, Copy, Debug)]
pub enum EngineCommand {
    Start,
    Stop,
    Restart,
    AutoRestart(bool),
    Inspect,
}

enum Message {
    Wake(Key),
    Request(
        RouteId,
        Option<EngineCommand>,
        SyncSender<Result<EngineSnapshot, Error>>,
    ),
    Shutdown,
}

struct Dispatcher {
    // Hold handles through the last wake. A watcher can be returning from
    // its final send when the route has already consumed the result.
    workers: Vec<JoinHandle<()>>,
    worker_limit: usize,
    core: EngineRuntime,
    inventory: ResourceInventory,
    epoch: Instant,
    events: Events,
    inbox: SyncSender<Message>,
    factory: Factory,
}

impl Dispatcher {
    fn elapsed(&self) -> Duration {
        self.epoch.elapsed()
    }
    fn tick(&mut self) -> Result<(), Error> {
        let now = self.elapsed().as_secs();
        if now > self.core.now() {
            self.core.advance(now)?;
        }
        Ok(())
    }

    fn reap_workers(&mut self) {
        let mut index = 0;
        while index < self.workers.len() {
            if self.workers[index].is_finished() {
                // A missing terminal message is handled by that route's
                // disconnected mailbox, never as a global failure.
                let _ = self.workers.swap_remove(index).join();
            } else {
                index += 1;
            }
        }
    }

    fn run(
        mut self,
        mut slots: BTreeMap<RouteId, Slot>,
        rx: Receiver<Message>,
        closing: Arc<AtomicBool>,
    ) -> Result<(), Error> {
        let mut shutdown = None;
        let mut audit = WATCHDOG;
        loop {
            let next = slots
                .values()
                .filter_map(Slot::deadline)
                .fold(audit, Duration::min);
            let mut timeout = next.saturating_sub(self.elapsed());
            if shutdown.is_some() && !self.workers.is_empty() {
                timeout = timeout.min(Duration::from_millis(5));
            }
            let message = rx.recv_timeout(timeout);
            self.reap_workers();
            self.tick()?;
            if closing.load(Ordering::Acquire) && shutdown.is_none() {
                shutdown = Some(self.elapsed() + Duration::from_secs(3));
                for slot in slots.values_mut() {
                    slot.command(&mut self, EngineCommand::Stop)?;
                }
            }
            match message {
                Ok(Message::Request(id, cmd, reply)) => {
                    let result = slots
                        .get_mut(&id)
                        .ok_or(Error::UnknownRoute)
                        .and_then(|slot| {
                            if shutdown.is_some() {
                                return Err(Error::Cancelled);
                            }
                            if let Some(cmd) = cmd {
                                slot.command(&mut self, cmd)?;
                            }
                            slot.snapshot(&self)
                        });
                    let _ = reply.try_send(result);
                }
                Ok(Message::Wake(key)) => {
                    if let Some(slot) = slots.get_mut(&key.owner.route) {
                        slot.dispatch(&mut self, key, false);
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Error::Executor),
                _ => (),
            }
            let now = self.elapsed();
            let sweep = now >= audit;
            if sweep {
                audit = now + WATCHDOG;
            }
            for slot in slots.values_mut() {
                // No child reads on a routine sweep. Only check the bounded
                // mailboxes for lost wakeups and service expired deadlines.
                if sweep {
                    if let Some(key) = slot.key() {
                        slot.dispatch(&mut self, key, true);
                    }
                }
                if slot.deadline().is_some_and(|d| d <= now) {
                    if let Err(error) = slot.due(&mut self) {
                        slot.fault(error);
                    }
                }
            }
            if let Some(end) = shutdown {
                if self.inventory.records.is_empty() && self.workers.is_empty() {
                    return Ok(());
                }
                if now >= end {
                    return Err(Error::Timeout);
                }
            }
        }
    }
}

/// A trusted factory builds a foreground engine command supporting stdin EOF.
/// It runs on a worker, never on the caller or dispatcher thread.
pub struct EngineSupervisor {
    tx: SyncSender<Message>,
    events: Events,
    closing: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<(), Error>>>,
}

impl EngineSupervisor {
    pub fn new(
        profile: Profile,
        assignments: Vec<(RouteId, Vec<Group>)>,
        factory: impl Fn(Instance) -> Command + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let core = EngineRuntime::new(profile)?;
        let mut groups = BTreeSet::new();
        let mut slots = BTreeMap::new();
        for (id, users) in assignments {
            let instance = core.state(id)?.instance;
            for group in &users {
                if matches!(group,Group::Tree(pid) if !pid.is_valid()) {
                    return Err(Error::InvalidProcess);
                }
                if !groups.insert(*group) {
                    return Err(Error::Duplicate);
                }
            }
            if slots.insert(id, Slot::new(instance, users)).is_some() {
                return Err(Error::Duplicate);
            }
        }
        let (tx, rx) = mpsc::sync_channel(64);
        let events = Events::default();
        let closing = Arc::new(AtomicBool::new(false));
        let dispatcher = Dispatcher {
            workers: Vec::new(),
            // Allow one retiring reader per route as well as its successor.
            worker_limit: slots.len().saturating_mul(2),
            core,
            inventory: ResourceInventory::default(),
            epoch: Instant::now(),
            events: events.clone(),
            inbox: tx.clone(),
            factory: Arc::new(factory),
        };
        let flag = closing.clone();
        let worker = thread::Builder::new()
            .name("ng-supervisor".into())
            .spawn(move || dispatcher.run(slots, rx, flag))
            .map_err(|_| Error::Executor)?;
        Ok(Self {
            tx,
            events,
            closing,
            worker: Some(worker),
        })
    }

    fn request(&self, id: RouteId, cmd: Option<EngineCommand>) -> Result<EngineSnapshot, Error> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.tx
            .try_send(Message::Request(id, cmd, tx))
            .map_err(|e| match e {
                mpsc::TrySendError::Full(_) => Error::Busy,
                mpsc::TrySendError::Disconnected(_) => Error::Executor,
            })?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => Error::Timeout,
                _ => Error::Executor,
            })?
    }

    /// Acknowledges the command. Completion is visible via events or snapshots.
    pub fn command(&self, id: RouteId, cmd: EngineCommand) -> Result<EngineSnapshot, Error> {
        self.request(id, Some(cmd))
    }

    pub fn snapshot(&self, id: RouteId) -> Result<EngineSnapshot, Error> {
        self.request(id, None)
    }

    /// Single consumable, bounded FIFO. A slow consumer can refresh snapshots.
    pub fn next_event(&self, timeout: Duration) -> Result<Option<EngineEvent>, Error> {
        let (queue, wake) = &*self.events;
        let guard = queue.lock().map_err(|_| Error::Executor)?;
        let (mut queue, _) = wake
            .wait_timeout_while(guard, timeout, |q| q.is_empty())
            .map_err(|_| Error::Executor)?;
        Ok(queue.pop_front())
    }

    pub fn shutdown(&mut self) -> Result<(), Error> {
        self.closing.store(true, Ordering::Release);
        let _ = self.tx.try_send(Message::Shutdown);
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| Error::Executor)??;
        }
        Ok(())
    }
}
impl Drop for EngineSupervisor {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
