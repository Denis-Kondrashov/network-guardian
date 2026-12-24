//! Per-route ownership, deadlines and telemetry. Recovery policy and work
//! identity belong exclusively to the shared EngineRuntime.
use super::*;
use EngineEventKind as Event;
use EnginePhase as Phase;

fn registry(error: RegistryError) -> Error {
    match error {
        RegistryError::Exhausted => Error::Exhausted,
        RegistryError::Stale => Error::StaleEvent,
        RegistryError::Expired => Error::Timeout,
        _ => Error::Observation,
    }
}

pub(super) struct Slot {
    status: EngineStatus,
    generation: u64,
    pub(super) dirty: bool,
    configured: Vec<Group>,
    binding_generation: u64,
    launch: Option<Work>,
    child: Option<ManagedEngine>,
    watch: Option<Watch>,
    check_at: Option<Duration>,
    retry: Option<(Duration, Timer)>,
    restart: bool,
    started: Option<Duration>,
    confirmed: Option<Duration>,
    loss: Option<Duration>,
    eof: Option<Instant>,
    stopping: Option<Duration>,
}

impl Slot {
    pub fn new(instance: Instance, configured: Vec<Group>) -> Self {
        Self {
            dirty: false,
            generation: 0,
            status: EngineStatus {
                route: instance.route,
                instance,
                resource: None,
                pid: None,
                phase: Phase::Stopped,
                groups: 0,
                stats: EngineStats::default(),
                uptime: Duration::ZERO,
                delay: None,
                auto_restart: true,
                desired_running: false,
                stable: false,
            },
            configured,
            binding_generation: 0,
            launch: None,
            child: None,
            watch: None,
            check_at: None,
            retry: None,
            restart: false,
            started: None,
            confirmed: None,
            loss: None,
            eof: None,
            stopping: None,
        }
    }

    pub(super) fn last_seen(&self, id: u32) -> Option<guardian_config::LastSeen> {
        (self.generation != 0).then_some(guardian_config::LastSeen {
            id,
            generation: self.generation,
            exits: self.status.stats.exits,
        })
    }

    pub(super) fn configure(
        &mut self,
        d: &mut Dispatcher,
        policy: EnginePolicy,
        added: bool,
    ) -> Result<(), Error> {
        let id = self.status.route;
        let old = d.core.state(id)?.engine_policy;
        self.status.auto_restart = policy.auto_restart();
        if !policy.enabled() || (!policy.auto_restart() && self.retry.is_some()) {
            self.stop(d, false)?;
        }
        d.core.configure(id, policy)?;
        if let Some((deadline, previous)) = self.retry {
            let Recovery::Scheduled(timer) = d.core.state(id)?.recovery else {
                return Err(Error::WrongState);
            };
            if previous != timer {
                // Preserve the sub-second offset of the original observation.
                let due = if timer.due >= previous.due {
                    deadline + Duration::from_secs(timer.due - previous.due)
                } else {
                    deadline.saturating_sub(Duration::from_secs(previous.due - timer.due))
                };
                self.retry = Some((due, timer));
                self.event(d, Event::RestartScheduled);
            }
        }
        if old.stable_secs() != policy.stable_secs() && self.status.phase == Phase::Running {
            // A policy edit is not a fresh observation.
            self.status.stable = false;
            self.check_at = Some(d.elapsed());
        }
        if policy.enabled() && (added || !old.enabled()) {
            if self.status.phase == Phase::Stopping {
                self.restart = true;
            } else {
                self.start(d, None)?;
            }
        }
        Ok(())
    }

    pub fn key(&self) -> Option<Key> {
        Some(Key {
            owner: self.status.instance,
            id: self.status.resource?,
        })
    }

    pub(super) fn waiting(&self) -> bool {
        self.retry.is_some()
    }

    pub fn deadline(&self) -> Option<Duration> {
        self.check_at.or(self.retry.map(|(due, _)| due))
    }

    fn current(&self, d: &Dispatcher) -> EngineStatus {
        let mut status = self.status;
        status.desired_running = self.restart
            || d.core
                .state(status.route)
                .is_ok_and(|s| s.intent == Intent::Connected);
        if let Some(start) = self.started {
            status.uptime = d.elapsed().saturating_sub(start);
        }
        status.groups = status
            .resource
            .and_then(|id| d.inventory.get(id))
            .map_or(0, |r| r.users().count());
        status.delay = self
            .retry
            .map(|(deadline, _)| deadline.saturating_sub(d.elapsed()));
        status
    }

    pub fn snapshot(&self, d: &Dispatcher) -> Result<EngineSnapshot, Error> {
        let users = self
            .status
            .resource
            .and_then(|id| d.inventory.get(id))
            .map(|r| r.users().collect())
            .unwrap_or_default();
        Ok(EngineSnapshot {
            status: self.current(d),
            users,
            runtime: *d.core.state(self.status.route)?,
        })
    }

    fn event(&self, d: &Dispatcher, kind: Event) {
        let event = EngineEvent {
            at: d.elapsed(),
            kind,
            status: self.current(d),
        };
        let (queue, wake, lost) = &*d.events;
        if let Ok(mut events) = queue.lock() {
            if events.len() >= EVENT_CAPACITY {
                events.pop_front();
                lost.fetch_add(1, Ordering::Relaxed);
            }
            events.push_back(event);
            wake.notify_one();
        }
    }

    pub fn fault(&mut self, error: Error) {
        self.status.phase = Phase::Failed;
        self.status.stable = false;
        self.status.stats.last_error = Some(EngineError::Operation(error));
        self.check_at = None;
        self.retry = None;
    }

    pub fn command(&mut self, d: &mut Dispatcher, cmd: EngineCommand) -> Result<(), Error> {
        match cmd {
            EngineCommand::Start => {
                if self.status.phase != Phase::Stopped {
                    return Err(Error::Busy);
                }
                self.start(d, None)
            }
            EngineCommand::Stop => self.stop(d, false),
            EngineCommand::Restart => self.stop(d, true),
            EngineCommand::AutoRestart(enabled) => {
                let policy = d.core.state(self.status.route)?.engine_policy;
                self.configure(d, policy.with_auto_restart(enabled), false)
            }
            EngineCommand::Inspect => {
                if self.child.is_none()
                    || !matches!(self.status.phase, Phase::Running | Phase::Unknown)
                {
                    return Err(Error::WrongState);
                }
                self.observe(d, None)
            }
        }
    }

    fn start(&mut self, d: &mut Dispatcher, timer: Option<Timer>) -> Result<(), Error> {
        if self.key().is_some() {
            return Err(Error::Busy);
        }
        let id = d.inventory.next_id().map_err(registry)?;
        let work = d.core.start(self.status.route, timer)?;
        let key = Key {
            owner: work.instance,
            id,
        };
        d.inventory
            .register(
                id,
                ResourceKind::Route(Kind::Engine),
                ResourceOwner::route(work.instance),
            )
            .map_err(registry)?;
        d.inventory
            .begin(id, work, d.core.now())
            .map_err(registry)?;
        self.status.instance = work.instance;
        self.status.resource = Some(id);
        self.status.phase = Phase::Starting;
        self.status.uptime = Duration::ZERO;
        self.launch = Some(work);
        self.check_at = Some(Duration::from_secs(
            work.deadline.try_into().map_err(|_| Error::Clock)?,
        ));
        if timer.is_some() {
            self.event(d, Event::RestartAttempted);
        }
        match Watch::start(key, d) {
            Ok(w) => self.watch = Some(w),
            Err(e) => self.failed(d, key, e)?,
        }
        Ok(())
    }

    fn failed(&mut self, d: &mut Dispatcher, key: Key, error: Error) -> Result<(), Error> {
        let work = self.launch.take().ok_or(Error::StaleEvent)?;
        self.check_at = None;
        self.watch = None;
        d.inventory.abort_spawn(key.id, work).map_err(registry)?;
        self.status.resource = None;
        let intended = d.core.state(key.owner.route)?.intent == Intent::Stopped;
        d.core.launch_failed(work, error)?;
        if intended {
            return self.stopped(d);
        }
        self.failure(d, error);
        self.schedule(d)
    }

    fn failure(&mut self, d: &Dispatcher, error: Error) {
        let stats = &mut self.status.stats;
        stats.failures = stats.failures.saturating_add(1);
        stats.last_error = Some(EngineError::Operation(error));
        self.status.phase = Phase::Failed;
        self.loss.get_or_insert(d.elapsed());
        self.event(d, Event::RestartFailed);
    }

    fn schedule(&mut self, d: &mut Dispatcher) -> Result<(), Error> {
        if !self.status.auto_restart {
            self.loss = None;
            return self.stopped(d);
        }
        let Recovery::Scheduled(timer) = d.core.state(self.status.route)?.recovery else {
            return Err(d
                .core
                .state(self.status.route)?
                .error
                .unwrap_or(Error::Clock));
        };
        // Runtime time is whole seconds. Preserve the entire delay from
        // acceptance, even if the fault happened just before a tick.
        self.retry = Some((
            d.elapsed() + Duration::from_secs(timer.due.saturating_sub(d.core.now())),
            timer,
        ));
        self.status.phase = Phase::Waiting;

        self.event(d, Event::RestartScheduled);
        Ok(())
    }

    fn stop(&mut self, d: &mut Dispatcher, restart: bool) -> Result<(), Error> {
        self.restart = restart;
        self.loss = None;
        if self.status.phase == Phase::Stopping
            && d.core.state(self.status.route)?.intent == Intent::Stopped
        {
            return Ok(());
        }
        if self.status.phase == Phase::Stopped {
            return if restart { self.stopped(d) } else { Ok(()) };
        }
        d.core.stop(self.status.route)?;
        if self.retry.take().is_some() {
            self.event(d, Event::RestartCancelled);
        }
        if self.key().is_none() {
            return self.stopped(d);
        }
        self.status.phase = Phase::Stopping;
        self.status.stable = false;
        if let Some(watch) = &self.watch {
            watch.cancel();
        }
        if self.child.is_some() {
            self.close(d)?;
        }
        Ok(())
    }

    fn stopped(&mut self, d: &mut Dispatcher) -> Result<(), Error> {
        self.status.phase = Phase::Stopped;
        self.check_at = None;
        self.stopping = None;
        self.event(d, Event::Stopped);
        if std::mem::take(&mut self.restart) {
            self.start(d, None)?;
        }
        Ok(())
    }

    // Cancel a pending read, detach only this resource's actual users and
    // request shutdown through the exact Child. No retirement on command.
    fn cleanup(&mut self, d: &mut Dispatcher) -> Result<Work, Error> {
        let key = self.key().ok_or(Error::WrongState)?;
        let record = d.inventory.get(key.id).ok_or(Error::UnknownOwner)?;
        let users: Vec<_> = record.users().collect();
        if record.lifecycle == Lifecycle::Pending {
            d.inventory
                .mark_lost(key.id, record.work.ok_or(Error::WrongState)?)
                .map_err(registry)?;
        }
        for user in users {
            d.inventory
                .detach(key.id, ResourceOwner::group(key.owner, user))
                .map_err(registry)?;
        }
        let work = d.core.cleanup(key.owner)?;
        d.inventory
            .begin(key.id, work, d.core.now())
            .map_err(registry)?;
        Ok(work)
    }

    fn close(&mut self, d: &mut Dispatcher) -> Result<(), Error> {
        let work = self.cleanup(d)?;
        self.child
            .as_mut()
            .ok_or(Error::WrongState)?
            .request_exit(&d.inventory, work, d.core.now())
            .map_err(registry)?;
        self.stopping = Some(d.elapsed());
        self.check_at = Some(d.elapsed() + Duration::from_millis(20));
        Ok(())
    }

    pub fn dispatch(&mut self, d: &mut Dispatcher, key: Key, audit: bool) {
        if self.key() != Some(key) {
            return;
        }
        if let Err(e) = self.receive(d, key, audit) {
            self.fault(e);
        }
    }

    fn receive(&mut self, d: &mut Dispatcher, key: Key, audit: bool) -> Result<(), Error> {
        let Some(update) = self.watch.as_ref().and_then(Watch::next) else {
            return Ok(());
        };
        if audit {
            self.event(d, Event::ObservationLost);
        }
        match update {
            Update::Failed(error) => self.failed(d, key, error),
            Update::Launched(child) => {
                let work = self.launch.take().ok_or(Error::StaleEvent)?;
                if child.id() != key.id || child.owner() != ResourceOwner::route(key.owner) {
                    return Err(Error::UnknownOwner);
                }
                child.bind(&mut d.inventory, work).map_err(registry)?;
                self.dirty = true;
                self.generation = key.owner.generation;
                self.status.pid = Some(child.pid());
                self.status.stats.starts = self.status.stats.starts.saturating_add(1);
                self.started = Some(d.elapsed());
                self.child = Some(child);
                self.event(d, Event::Started);
                if d.core.state(key.owner.route)?.work != Some(work) {
                    // Late spawn after Stop or timeout. Keep sole ownership
                    // until a fresh Stop confirms absence.
                    self.status.phase = Phase::Stopping;
                    self.close(d)
                } else {
                    self.observe(d, Some(work))
                }
            }
            Update::Eof(at) => {
                self.watch = None;
                self.eof = Some(at);
                self.check(d)
            }
            Update::Lost => {
                self.watch = None;
                if self.launch.is_some() {
                    return self.failed(d, key, Error::Executor);
                }
                if !audit {
                    self.event(d, Event::ObservationLost);
                }
                self.check(d)
            }
        }
    }

    pub fn due(&mut self, d: &mut Dispatcher) -> Result<(), Error> {
        d.tick()?;
        self.check_at = None;
        if let Some((_, timer)) = self.retry.take() {
            return self.start(d, Some(timer));
        }
        if self.launch.is_some() {
            // An in-flight effect still owns the slot. A timeout cannot
            // authorize another spawn until the executor returns.
            if let Some(watch) = &self.watch {
                watch.cancel();
            }
            if self.status.phase != Phase::Stopping {
                self.status.phase = Phase::Unknown;
                self.status.stats.last_error = Some(EngineError::Operation(Error::Timeout));
                self.event(d, Event::ObservationLost);
            }
            return Ok(());
        }
        self.check(d)
    }

    fn check(&mut self, d: &mut Dispatcher) -> Result<(), Error> {
        if let Some(since) = self.stopping {
            let child = self.child.as_mut().ok_or(Error::WrongState)?;
            match child.child.try_wait() {
                Ok(Some(_)) => return self.finish(d),
                Ok(None) if d.elapsed().saturating_sub(since) >= Duration::from_millis(250) => {
                    child.child.kill().map_err(|_| Error::Executor)?;
                }
                Err(_) => self.event(d, Event::ObservationLost),
                _ => (),
            }
            let elapsed = d.elapsed().saturating_sub(since);
            let delay = if elapsed < Duration::from_millis(40) {
                Duration::from_millis(2)
            } else if elapsed < Duration::from_secs(2) {
                Duration::from_millis(40)
            } else {
                self.status.stats.last_error = Some(EngineError::Operation(Error::Timeout));
                WATCHDOG
            };
            self.check_at = Some(d.elapsed() + delay);
            return Ok(());
        }
        self.observe(d, None)
    }

    fn observe(&mut self, d: &mut Dispatcher, start: Option<Work>) -> Result<(), Error> {
        let key = self.key().ok_or(Error::WrongState)?;
        let work = if let Some(work) = start {
            work
        } else {
            let work = d.core.inspect(key.owner)?;
            d.inventory
                .begin(key.id, work, d.core.now())
                .map_err(registry)?;
            work
        };
        let sample = self
            .child
            .as_mut()
            .ok_or(Error::WrongState)?
            .observe(&d.inventory, work, d.core.now())
            .map_err(registry)?;
        let outcome = d.inventory.apply(&sample.observation, d.core.now()).outcome;
        self.check_at = None;
        match (sample.state, outcome) {
            (ProcessState::Exited(_), Outcome::Missing) => self.finish(d),
            (ProcessState::Running, Outcome::Matches) => {
                let first = self.confirmed.is_none();
                if !first && self.status.phase == Phase::Unknown {
                    self.confirmed = Some(d.elapsed());
                }
                let since = *self.confirmed.get_or_insert(d.elapsed());
                let interval = Duration::from_secs(
                    d.core.state(self.status.route)?.engine_policy.stable_secs(),
                );
                let stable = d.elapsed().saturating_sub(since) >= interval;
                d.core.running(work, stable)?;
                if first {
                    self.binding_generation = self
                        .binding_generation
                        .checked_add(1)
                        .ok_or(Error::Exhausted)?;
                    for &group in &self.configured {
                        let binding = Binding {
                            group,
                            generation: self.binding_generation,
                        };
                        d.inventory
                            .attach(key.id, ResourceOwner::group(key.owner, binding))
                            .map_err(registry)?;
                    }
                }
                self.status.phase = Phase::Running;
                self.status.stable = stable;
                self.event(d, Event::Reconciled);
                if first {
                    self.event(d, Event::Running);
                    if let Some(loss) = self.loss.take() {
                        let stats = &mut self.status.stats;
                        stats.recoveries = stats.recoveries.saturating_add(1);
                        stats.recovery_time = Some(d.elapsed().saturating_sub(loss));
                        self.event(d, Event::Restarted);
                    }
                }
                if !stable {
                    self.check_at = Some(since + interval);
                }
                self.fallback(d);
                Ok(())
            }
            (ProcessState::Unavailable(_) | ProcessState::Unverified, _) => {
                d.core.uncertain(work)?;
                self.status.phase = Phase::Unknown;
                self.status.stable = false;
                self.status.stats.last_error = Some(EngineError::Operation(Error::Observation));
                self.event(d, Event::ObservationLost);
                self.check_at = Some(d.elapsed() + WATCHDOG);
                self.fallback(d);
                Ok(())
            }
            _ => Err(Error::Observation),
        }
    }

    // EOF may precede waitability by a few scheduler ticks. Only a route
    // without a reader gets this targeted, rate-limited fallback.
    fn fallback(&mut self, d: &Dispatcher) {
        if self.watch.is_none() {
            let delay = if self
                .eof
                .is_some_and(|t| t.elapsed() < Duration::from_millis(20))
            {
                Duration::from_millis(2)
            } else {
                WATCHDOG
            };
            self.check_at = Some(d.elapsed() + delay);
        }
    }

    fn finish(&mut self, d: &mut Dispatcher) -> Result<(), Error> {
        let detected = Instant::now();
        let key = self.key().ok_or(Error::WrongState)?;
        let state = d.core.state(key.owner.route)?;
        let intended = state.intent == Intent::Stopped;
        let work = match state.work {
            Some(w) if w.operation == Operation::Stop => w,
            _ => self.cleanup(d)?,
        };
        let sample = self
            .child
            .as_mut()
            .ok_or(Error::WrongState)?
            .observe(&d.inventory, work, d.core.now())
            .map_err(registry)?;
        let ProcessState::Exited(status) = sample.state else {
            return Err(Error::Observation);
        };
        if d.inventory.apply(&sample.observation, d.core.now()).outcome != Outcome::Matches {
            return Err(Error::Observation);
        }
        d.inventory
            .retire(key.id, sample.identity.owner)
            .map_err(registry)?;
        d.core.retired(work)?;
        let stats = &mut self.status.stats;
        stats.delivery = Some(detected.elapsed());
        stats.detection = self
            .eof
            .take()
            .map(|at| detected.saturating_duration_since(at));
        stats.last_exit = Some(status);
        stats.exits = stats.exits.saturating_add(1);
        self.dirty = true;
        self.status.uptime = self
            .started
            .take()
            .map_or(Duration::ZERO, |t| d.elapsed().saturating_sub(t));
        self.status.phase = Phase::Stopped;
        self.status.stable = false;
        self.event(d, Event::Exited);
        self.child = None;
        self.watch = None;
        self.check_at = None;
        self.stopping = None;
        let early = self.confirmed.take().is_none();
        if !intended {
            let stats = &mut self.status.stats;
            stats.crashes = stats.crashes.saturating_add(1);
            stats.last_error = Some(EngineError::UnexpectedExit(status));
            self.loss.get_or_insert(d.elapsed());
            self.event(d, Event::UnexpectedExit);
            if early {
                self.failure(d, Error::Adapter(Operation::Start));
            }
        }
        self.status.pid = None;
        self.status.resource = None;
        if intended {
            self.stopped(d)
        } else {
            self.schedule(d)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian::scenario::{profile, A};
    use std::io::Read;

    #[test]
    fn missing_reader_rechecks_only_the_owned_child_and_confirms_stability() {
        // A private instance of this test binary behaves like the EOF helper.
        const CHILD: &str = "NG_SUPERVISOR_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let _ = std::io::stdin().read(&mut [0]);
            return;
        }
        let core = EngineRuntime::new(profile()).unwrap();
        let mut slot = Slot::new(core.state(A).unwrap().instance, vec![Group::Docker]);
        let (inbox, rx) = mpsc::sync_channel(4);
        let mut d = Dispatcher {
            workers: Vec::new(),
            worker_limit: 2,
            core,
            inventory: ResourceInventory::default(),
            epoch: Instant::now(),
            events: Events::default(),
            inbox,
            factory: Arc::new(|_| {
                let mut cmd = Command::new(std::env::current_exe().unwrap());
                cmd.arg("missing_reader_rechecks_only_the_owned_child")
                    .env(CHILD, "1");
                cmd
            }),
        };
        slot.command(&mut d, EngineCommand::Start).unwrap();
        let Message::Wake(key) = rx.recv_timeout(Duration::from_secs(3)).unwrap() else {
            panic!("wake")
        };
        slot.dispatch(&mut d, key, false);
        assert_eq!(slot.status.phase, Phase::Running);
        assert!(!slot.status.stable);
        let original = slot.snapshot(&d).unwrap().users;
        slot.watch = Some(Watch::disconnected());
        slot.dispatch(&mut d, key, true);
        assert_eq!(slot.status.phase, Phase::Running);
        assert_eq!(slot.status.stats.exits, 0);
        assert!(slot.deadline().is_some());
        d.epoch -= STABLE;
        slot.due(&mut d).unwrap();
        assert!(slot.status.stable);
        assert_eq!(slot.snapshot(&d).unwrap().users, original);
        let child = slot.child.as_mut().unwrap();
        child.child.stdin.take();
        child.wait_for_exit(Duration::from_secs(3)).unwrap();
        slot.due(&mut d).unwrap();
        assert_eq!(slot.status.phase, Phase::Waiting);
        assert_eq!(slot.status.stats.crashes, 1);
        assert!(d.inventory.records.is_empty());
    }
}
