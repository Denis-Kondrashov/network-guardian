use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteId(pub char);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServerId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Server {
    pub id: ServerId,
    pub exit: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub id: RouteId,
    pub hops: Vec<ServerId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instance {
    pub(crate) session: u128,
    pub route: RouteId,
    pub generation: u64,
}

impl Instance {
    /// Compare control sessions without exposing the opaque session value.
    pub fn same_session(self, other: Self) -> bool {
        self.session == other.session
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum App {
    Chrome,
    Firefox,
    Ide,
    Terminal,
    Git,
    Python,
    Node,
    Custom(u32),
    /// Persistent user rule selected only at a controlled tree boundary.
    TreeRoot(u32),
    DockerCli,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessId {
    pub pid: u32,
    pub launch: u64,
    pub generation: u64,
}

impl ProcessId {
    /// Structural validity alone cannot establish process membership.
    pub fn is_valid(self) -> bool {
        self.pid != 0 && self.launch != 0 && self.generation != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Controlled,
    External,
    Child(ProcessId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    Tree(ProcessId),
    Docker,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Process(ProcessId),
    Reuse(ProcessId, App),
    Docker,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination<'a> {
    OutsideRules,
    Confirmed(&'a str),
    Ambiguous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow<'a> {
    pub owner: Owner,
    pub destination: Destination<'a>,
    pub denied: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Via(RouteId, Path),
    Block(Block),
    Direct(Direct),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    Tree,
    Docker,
    Site,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direct {
    Unbound,
    Temporary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    Denied,
    UnknownOwner,
    Uncontrolled,
    Conflict,
    UncertainDestination,
    UnknownRoute,
    NotReady,
    Protection,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    Unknown,
    Confirmed,
    Broken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    EmptyProfile,
    Duplicate,
    UnknownServer,
    UnknownRoute,
    InvalidDomain,
    UnsupportedChain,
    InvalidProcess,
    StaleVersion,
    Replay,
    StaleEvent,
    WrongState,
    InvalidGrant,
    Clock,
    SessionExhausted,
    Exhausted,
    UnknownOwner,
    Unsupported,
    Observation,
    Timeout,
    Busy,
    Cancelled,
    Executor,
    HistoryFull,
    TopologyChange,
    Adapter(Operation),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Inspect,
    Guard,
    Verify,
    Release,
    Grant,
    CreateTun,
    CreateDns,
    Start,
    Stop,
    Revoke,
    CloseDirect,
}
