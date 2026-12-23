//! One thread per launch. It performs spawn and then sleeps in a pipe
//! read. The sole Child is transferred to the dispatcher before the read.
use super::*;
use std::{io::Read, process::Stdio};

pub(super) enum Update {
    Launched(ManagedEngine),
    Failed(Error),
    Eof(Instant),
    Lost,
}

pub(super) struct Watch {
    updates: Receiver<Update>,
    cancel: Arc<AtomicBool>,
}

impl Watch {
    #[cfg(test)]
    pub(super) fn disconnected() -> Self {
        let (_, updates) = mpsc::sync_channel(2);
        Self {
            updates,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
    pub(super) fn start(key: Key, dispatcher: &mut Dispatcher) -> Result<Self, Error> {
        if dispatcher.workers.len() >= dispatcher.worker_limit {
            return Err(Error::Executor);
        }
        let factory = dispatcher.factory.clone();
        let inbox = dispatcher.inbox.clone();
        // At most one launch result and one terminal hint. Wakeups can be
        // coalesced or lost without losing ownership of either result.
        let (tx, updates) = mpsc::sync_channel(2);
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let worker = thread::Builder::new()
            .name("ng-engine".into())
            .spawn(move || {
                let post = |update| {
                    if tx.send(update).is_err() {
                        return false;
                    }
                    let _ = inbox.try_send(Message::Wake(key));
                    true
                };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut command = factory(key.owner);
                    if flag.load(Ordering::Acquire) {
                        return Err(Error::Cancelled);
                    }
                    ManagedEngine::launch(
                        key.id,
                        ResourceOwner::route(key.owner),
                        &mut command,
                        Stdio::piped(),
                    )
                    .map_err(|_| Error::Adapter(Operation::Start))
                }));
                let mut engine = match result {
                    Ok(Ok(engine)) => engine,
                    Ok(Err(error)) => {
                        post(Update::Failed(error));
                        return;
                    }
                    Err(_) => {
                        post(Update::Failed(Error::Executor));
                        return;
                    }
                };
                let pipe = engine.child.stdout.take();
                if !post(Update::Launched(engine)) {
                    return;
                }
                // EOF is only a hint. A program may close stdout before exit.
                let mut buf = [0; 512];
                let Some(mut pipe) = pipe else {
                    post(Update::Lost);
                    return;
                };
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) => {
                            let eof = Instant::now();
                            drop(pipe);
                            post(Update::Eof(eof));
                            return;
                        }
                        Ok(_) => (),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                        Err(_) => {
                            post(Update::Lost);
                            return;
                        }
                    }
                }
            })
            .map_err(|_| Error::Executor)?;
        dispatcher.workers.push(worker);
        Ok(Self { updates, cancel })
    }

    pub(super) fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub(super) fn next(&self) -> Option<Update> {
        match self.updates.try_recv() {
            Ok(value) => Some(value),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Update::Lost),
        }
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        // A launch still executing must never block another route. If the
        // receiver disappears, its sole Child is dropped on the worker.
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian::scenario::{profile, A};

    fn setup() -> (Dispatcher, Slot, Receiver<Message>) {
        let core = EngineRuntime::new(profile()).unwrap();
        let slot = Slot::new(core.state(A).unwrap().instance, vec![]);
        let (inbox, rx) = mpsc::sync_channel(8);
        // This project's own test binary exits after listing its tests.
        let d = Dispatcher {
            workers: Vec::new(),
            worker_limit: 2,
            core,
            inventory: ResourceInventory::default(),
            epoch: Instant::now(),
            events: Events::default(),
            inbox,
            factory: Arc::new(|_| {
                let mut cmd = Command::new(std::env::current_exe().unwrap());
                cmd.arg("--list");
                cmd
            }),
        };
        (d, slot, rx)
    }

    fn wake(rx: &Receiver<Message>) -> Key {
        let Message::Wake(key) = rx.recv_timeout(Duration::from_secs(3)).unwrap() else {
            panic!("missing wake")
        };
        key
    }

    #[test]
    fn missed_wakes_are_recovered_and_duplicates_cannot_create_another_timer() {
        let (mut d, mut slot, rx) = setup();
        slot.command(&mut d, EngineCommand::Start).unwrap();
        let old = wake(&rx);
        assert_eq!(wake(&rx), old);
        // Discard both notifications. Recovery reads the completed mailbox.
        slot.dispatch(&mut d, old, true);
        slot.dispatch(&mut d, old, true);
        let end = Instant::now() + Duration::from_secs(2);
        while slot.key().is_some() {
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(5));
            slot.due(&mut d).unwrap();
        }
        let state = slot.snapshot(&d).unwrap();
        assert!(matches!(state.runtime.recovery, Recovery::Scheduled(_)));
        assert_eq!(state.status.stats.crashes, 1);
        assert!(state.status.stats.last_exit.unwrap().success());
        assert!(d.inventory.records.is_empty());
        assert!(d
            .events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.kind == EngineEventKind::ObservationLost));
        slot.dispatch(&mut d, old, false);
        assert_eq!(slot.snapshot(&d).unwrap().runtime, state.runtime);
        slot.command(&mut d, EngineCommand::Restart).unwrap();
        let current = slot.key().unwrap();
        assert_ne!(current, old);
        slot.dispatch(&mut d, old, false);
        assert_eq!(slot.key(), Some(current));
        assert_eq!(
            slot.snapshot(&d).unwrap().status.phase,
            EnginePhase::Starting
        );
        // Consume and retire this launch as well.
        assert_eq!(wake(&rx), current);
        slot.command(&mut d, EngineCommand::Stop).unwrap();
        slot.dispatch(&mut d, current, false);
        let end = Instant::now() + Duration::from_secs(2);
        while slot.key().is_some() {
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(5));
            slot.due(&mut d).unwrap();
        }
        assert!(d.inventory.records.is_empty());
        assert_eq!(slot.snapshot(&d).unwrap().runtime.recovery, Recovery::Idle);
    }

    #[test]
    fn disconnected_reader_is_an_observation_loss_not_an_exit() {
        let watch = Watch::disconnected();
        assert!(matches!(watch.next(), Some(Update::Lost)));
    }

    #[test]
    fn expired_launch_reply_can_only_be_cleaned_up() {
        let (mut d, mut slot, rx) = setup();
        slot.command(&mut d, EngineCommand::Start).unwrap();
        let key = wake(&rx);
        d.core.advance(guardian::runtime::OP_TIMEOUT_SECS).unwrap();
        slot.due(&mut d).unwrap();
        assert_eq!(
            slot.snapshot(&d).unwrap().status.phase,
            EnginePhase::Unknown
        );
        assert_eq!(slot.command(&mut d, EngineCommand::Start), Err(Error::Busy));
        slot.dispatch(&mut d, key, false);
        let end = Instant::now() + Duration::from_secs(2);
        while slot.key().is_some() {
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(5));
            slot.due(&mut d).unwrap();
        }
        assert!(d.inventory.records.is_empty());
        assert!(!d
            .events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.kind == EngineEventKind::Running));
        assert_eq!(
            slot.snapshot(&d).unwrap().status.phase,
            EnginePhase::Waiting
        );
    }
}
