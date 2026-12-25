//! Linux resource accounting and observation of owned engine children.
//! A registry is local to one control session. It consumes attributed
//! observations and never interprets a successful command as a readback.
mod identity;
mod inventory;
mod observer;
mod ownership;
mod process;
mod reconcile;

pub use identity::*;
pub use inventory::*;
pub use observer::*;
pub use ownership::*;
pub use process::*;
pub use reconcile::*;

mod events;
mod supervisor;
pub use events::*;
pub use supervisor::*;

mod paths;
pub use paths::user_store;

mod configured;
mod history;
pub use configured::*;

pub mod guard_backend;

pub mod process_group;

pub mod management;
pub use management::ApplicationManager;
