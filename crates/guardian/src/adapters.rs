//! Commands are scoped to one route. A failed start must not leave a live worker.
use crate::domain::*;
use std::collections::BTreeSet;

pub trait Engine {
    fn start(&mut self, instance: Instance) -> Result<(), Error>;
    /// Idempotent even if the worker has already exited.
    fn stop(&mut self, route: RouteId) -> Result<(), Error>;
}

pub trait NetworkIsolation {
    fn create_tun(&mut self, instance: Instance) -> Result<(), Error>;
    fn create_dns(&mut self, instance: Instance) -> Result<(), Error>;
    fn close_direct(&mut self, route: RouteId) -> Result<(), Error>;
}

#[derive(Default)]
struct FailOnce(Option<(RouteId, Operation)>);

impl FailOnce {
    fn check(&mut self, id: RouteId, op: Operation) -> Result<(), Error> {
        if self.0 == Some((id, op)) {
            self.0 = None;
            return Err(Error::Adapter(op));
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct ModelEngine {
    running: BTreeSet<RouteId>,
    fault: FailOnce,
}

impl ModelEngine {
    pub fn failing(route: RouteId, op: Option<Operation>) -> Self {
        Self {
            fault: FailOnce(op.map(|op| (route, op))),
            ..Self::default()
        }
    }
}

impl Engine for ModelEngine {
    fn start(&mut self, instance: Instance) -> Result<(), Error> {
        self.fault.check(instance.route, Operation::Start)?;
        if !self.running.insert(instance.route) {
            return Err(Error::Duplicate);
        }
        Ok(())
    }

    fn stop(&mut self, route: RouteId) -> Result<(), Error> {
        self.fault.check(route, Operation::Stop)?;
        self.running.remove(&route);
        Ok(())
    }
}

#[derive(Default)]
pub struct ModelNetwork {
    fault: FailOnce,
}

impl ModelNetwork {
    pub fn failing(route: RouteId, op: Option<Operation>) -> Self {
        Self {
            fault: FailOnce(op.map(|op| (route, op))),
        }
    }
}

impl NetworkIsolation for ModelNetwork {
    fn create_tun(&mut self, instance: Instance) -> Result<(), Error> {
        self.fault.check(instance.route, Operation::CreateTun)
    }
    fn create_dns(&mut self, instance: Instance) -> Result<(), Error> {
        self.fault.check(instance.route, Operation::CreateDns)
    }
    fn close_direct(&mut self, route: RouteId) -> Result<(), Error> {
        self.fault.check(route, Operation::CloseDirect)
    }
}
