//! Bounded, GUI-independent process telemetry. No transport readiness claims.
use crate::ResourceId;
use guardian::{
    domain::{Error, Instance, RouteId},
    guard::Binding,
    runtime::State,
};
use std::{process::ExitStatus, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineEventKind {
    Started,
    Running,
    Exited,
    UnexpectedExit,
    RestartScheduled,
    RestartAttempted,
    Restarted,
    RestartFailed,
    RestartCancelled,
    Stopped,
    ObservationLost,
    Reconciled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnginePhase {
    Stopped,
    Starting,
    Running,
    Unknown,
    Stopping,
    Waiting,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineError {
    Operation(Error),
    UnexpectedExit(ExitStatus),
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineStats {
    pub starts: u64,
    pub exits: u64,
    pub crashes: u64,
    pub recoveries: u64,
    pub failures: u64,
    pub last_error: Option<EngineError>,
    pub last_exit: Option<ExitStatus>,
    /// Notification EOF to confirmed Child exit. Not kernel exit time.
    pub detection: Option<Duration>,
    /// Confirmed exit to acceptance by the route runtime.
    pub delivery: Option<Duration>,
    /// First confirmed loss to confirmed replacement, including delay.
    pub recovery_time: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineStatus {
    pub route: RouteId,
    pub instance: Instance,
    pub resource: Option<ResourceId>,
    pub pid: Option<u32>,
    pub phase: EnginePhase,
    pub groups: usize,
    pub stats: EngineStats,
    pub uptime: Duration,
    pub delay: Option<Duration>,
    pub auto_restart: bool,
    pub desired_running: bool,
    /// A second successful read after the stability interval. Process only.
    pub stable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineSnapshot {
    pub status: EngineStatus,
    pub users: Vec<Binding>,
    pub runtime: State,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineEvent {
    pub at: Duration,
    pub kind: EngineEventKind,
    pub status: EngineStatus,
}
