use crate::{Error, Result};
use guardian::{
    domain::{RouteId, RouteSpec, ServerId},
    runtime::{ENGINE_STABLE_SECS, RECOVERY_DELAYS},
};
use serde::{Deserialize, Serialize};

pub const VERSION: u32 = 2;
pub const HISTORY_VERSION: u32 = 1;
// Core maps the first number to 'A' and skips the surrogate range.
pub(crate) const LAST_ID: u32 = char::MAX as u32 - 64 - 0x800;
pub const MAX_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub revision: u64,
    pub next_id: u32,
    pub next_app_id: u32,
    pub settings: Settings,
    pub servers: Vec<ServerRef>,
    pub routes: Vec<Route>,
    pub applications: Vec<crate::Application>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub enable_new_routes: bool,
    pub default_route: Option<u32>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerRef {
    pub id: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub id: u32,
    pub name: String,
    pub enabled: bool,
    pub server_id: Option<u32>,
    pub recovery: RecoverySettings,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySettings {
    pub auto_restart: bool,
    pub initial_delay_secs: u64,
    pub max_delay_secs: u64,
    pub stable_secs: u64,
}
impl Default for RecoverySettings {
    fn default() -> Self {
        Self {
            auto_restart: true,
            initial_delay_secs: RECOVERY_DELAYS[0],
            max_delay_secs: RECOVERY_DELAYS[RECOVERY_DELAYS.len() - 1],
            stable_secs: ENGINE_STABLE_SECS,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: VERSION,
            revision: 1,
            next_id: 1,
            next_app_id: 1,
            applications: vec![],
            settings: Settings {
                enable_new_routes: true,
                default_route: None,
            },
            servers: vec![],
            routes: vec![],
        }
    }
}

#[derive(Clone, Debug)]
pub enum Change<'a> {
    Application(crate::AppChange<'a>),
    Add(&'a str),
    Rename(&'a str, &'a str),
    Enable(&'a str, bool),
    Remove(&'a str),
    Recovery(&'a str, RecoveryOption),
}
#[derive(Clone, Copy, Debug)]
pub enum RecoveryOption {
    AutoRestart(bool),
    Initial(u64),
    Maximum(u64),
    Stable(u64),
}

impl Config {
    pub fn route(&self, name: &str) -> Result<&Route> {
        self.routes
            .iter()
            .find(|r| r.name == name)
            .ok_or(Error::Invalid("Маршрут не найден"))
    }
    /// Return a validated replacement, leaving the original untouched on failure.
    pub fn changed(&self, change: Change<'_>) -> Result<Self> {
        self.validate()?;
        let mut next = self.clone();
        match change {
            Change::Application(edit) => next.edit_application(edit)?,
            Change::Add(name) => {
                let id = next.next_id;
                next.next_id = id.checked_add(1).ok_or(Error::Invalid("Исчерпаны ID"))?;
                next.routes.push(Route {
                    id,
                    name: name.into(),
                    enabled: self.settings.enable_new_routes,
                    server_id: None,
                    recovery: RecoverySettings::default(),
                });
            }
            Change::Remove(name) => {
                let route = self.route(name)?;
                if self.settings.default_route == Some(route.id) {
                    return Err(Error::Invalid("Маршрут используется как основной"));
                }
                if self
                    .applications
                    .iter()
                    .any(|a| a.rule.route_id == route.id)
                {
                    return Err(Error::Invalid("Маршрут используется правилом приложения"));
                }
                if route.enabled {
                    return Err(Error::Invalid(
                        "Для удаления сначала отключите маршрут командой route disable",
                    ));
                }
                next.routes.retain(|r| r.id != route.id);
            }
            Change::Rename(name, new) => next.find_mut(name)?.name = new.into(),
            Change::Enable(name, value) => next.find_mut(name)?.enabled = value,
            Change::Recovery(name, setting) => {
                let r = &mut next.find_mut(name)?.recovery;
                match setting {
                    RecoveryOption::AutoRestart(v) => r.auto_restart = v,
                    RecoveryOption::Initial(v) => r.initial_delay_secs = v,
                    RecoveryOption::Maximum(v) => r.max_delay_secs = v,
                    RecoveryOption::Stable(v) => r.stable_secs = v,
                }
            }
        }
        if next != *self {
            next.bump()?;
        }
        next.validate()?;
        Ok(next)
    }
    fn find_mut(&mut self, name: &str) -> Result<&mut Route> {
        self.routes
            .iter_mut()
            .find(|r| r.name == name)
            .ok_or(Error::Invalid("Маршрут не найден"))
    }
    pub(crate) fn bump(&mut self) -> Result<()> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or(Error::Invalid("Исчерпаны ревизии"))?;
        Ok(())
    }
}

impl Route {
    /// Deterministic mapping to the existing char-based Core ID. Skip surrogates.
    pub fn core_id(&self) -> Result<RouteId> {
        let code = self
            .id
            .checked_add(64)
            .filter(|_| self.id != 0)
            .and_then(|n| {
                if n >= 0xd800 {
                    n.checked_add(0x800)
                } else {
                    Some(n)
                }
            });
        code.and_then(char::from_u32)
            .map(RouteId)
            .ok_or(Error::Invalid("ID маршрута вне диапазона Core"))
    }
    /// A topology candidate only. The actual server and transport are still absent.
    pub fn spec(&self) -> Result<Option<RouteSpec>> {
        let id = self.core_id()?;
        Ok(self.server_id.map(|server| RouteSpec {
            id,
            hops: vec![ServerId(server)],
        }))
    }
    pub fn configuration_status(&self) -> &'static str {
        if self.server_id.is_some() {
            "server_unconfigured"
        } else {
            "unconfigured"
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    pub version: u32,
    pub config_revision: u64,
    pub routes: Vec<LastSeen>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastSeen {
    pub id: u32,
    pub generation: u64,
    pub exits: u64,
}
