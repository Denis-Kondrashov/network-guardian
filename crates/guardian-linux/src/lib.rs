//! Linux resource accounting for Network Guardian. No system effects.
//! A registry is local to one control session. It consumes attributed
//! observations and never interprets a successful command as a readback.
mod identity;
mod inventory;
mod ownership;
mod reconcile;

pub use identity::*;
pub use inventory::*;
pub use ownership::*;
pub use reconcile::*;
