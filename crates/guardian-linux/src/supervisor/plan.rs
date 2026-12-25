//! One dispatcher turn applies a validated plan. A disappearing route first
//! cancels its retry and releases its Child. Never discard a live slot.
use super::*;
use guardian_config::{History, HISTORY_VERSION};

pub(crate) struct Plan {
    pub revision: u64,
    pub routes: BTreeMap<RouteId, (u32, EnginePolicy)>,
}

impl Plan {
    pub(super) fn history(&self, slots: &BTreeMap<RouteId, Slot>) -> History {
        History {
            version: HISTORY_VERSION,
            config_revision: self.revision,
            routes: self
                .routes
                .iter()
                .filter_map(|(key, (id, _))| slots.get(key)?.last_seen(*id))
                .collect(),
        }
    }
}

impl Dispatcher {
    pub(super) fn apply(
        &mut self,
        slots: &mut BTreeMap<RouteId, Slot>,
        plan: &Plan,
    ) -> Result<(), Error> {
        let mut removed = vec![];
        let mut pending = false;
        for (&key, slot) in slots.iter_mut() {
            if let Some((_, policy)) = plan.routes.get(&key) {
                if !policy.enabled() || (!policy.auto_restart() && slot.waiting()) {
                    slot.command(self, EngineCommand::Stop)?;
                }
            } else {
                slot.command(self, EngineCommand::Stop)?;
                pending |= slot.key().is_some();
                removed.push(key);
            }
        }
        if pending {
            return Err(Error::Busy);
        }
        for key in removed {
            self.core.remove(key)?;
            slots.remove(&key);
        }
        self.worker_limit = plan.routes.len().saturating_mul(2);
        for (&id, &(_, policy)) in &plan.routes {
            let added = !slots.contains_key(&id);
            if added {
                self.core.add(id, policy)?;
            }
            let instance = self.core.state(id)?.instance;
            let slot = slots
                .entry(id)
                .or_insert_with(|| Slot::new(instance, vec![]));
            if added || self.core.state(id)?.engine_policy != policy {
                slot.configure(self, policy, added)?;
            }
        }
        Ok(())
    }
}

impl EngineSupervisor {
    pub(crate) fn apply(&self, plan: Arc<Plan>) -> Result<(), Error> {
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            let (tx, rx) = mpsc::sync_channel(1);
            self.tx
                .try_send(Message::Apply(plan.clone(), tx))
                .map_err(send_error)?;
            match rx
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .map_err(receive_error)?
            {
                Err(Error::Busy) if Instant::now() < end => {
                    thread::sleep(Duration::from_millis(10))
                }
                result => return result,
            }
        }
    }
}
