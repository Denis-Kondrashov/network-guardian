//! Persistent intent. No filesystem probes, process handles or network grants.
use crate::{
    validation::{invalid_character, validate_name},
    Config, Error, Result, Route,
};
use guardian::domain::App;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ApplicationId(pub u32);

impl ApplicationId {
    pub fn core_app(self) -> App {
        App::TreeRoot(self.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "platform", deny_unknown_fields)]
pub enum Selector {
    Linux { path: String },
}

impl Selector {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Linux { path } => {
                // Linux syntax even when this profile is read on another OS.
                if path.len() > 4095
                    || !path.starts_with('/')
                    || path[1..]
                        .split('/')
                        .any(|part| matches!(part, "" | "." | "..") || part.len() > 255)
                    || path.chars().any(|c| {
                        invalid_character(c)
                            || c.is_whitespace()
                            || !c.is_alphanumeric() && !"/._+-@".contains(c)
                    })
                {
                    return Err(Error::Invalid("Нужен абсолютный путь Linux без пробелов, аргументов, пустых компонентов, . и .."));
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Scope {
    ProcessTree,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Application {
    pub id: ApplicationId,
    pub name: String,
    pub selector: Selector,
    pub rule: RoutingRule,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingRule {
    pub route_id: u32,
    pub scope: Scope,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub enum AppChange<'a> {
    Add {
        name: &'a str,
        route: &'a str,
        selector: Selector,
    },
    Rename(&'a str, &'a str),
    SetRoute(&'a str, &'a str),
    Enable(&'a str, bool),
    Remove(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum DesiredAssignment {
    Strict(u32),
    RouteDisabled(u32),
    RuleDisabled,
    Removed,
}

/// The caller supplies an observation for one specific live tree, if available.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum ObservedAssignment {
    Unknown,
    Route(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum ApplicationState {
    Unknown,
    Matches,
    PendingControlledRestart,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Assignment {
    pub configured: Option<RoutingRule>,
    pub desired: DesiredAssignment,
    pub observed: ObservedAssignment,
    pub state: ApplicationState,
}

impl Assignment {
    fn new(
        configured: Option<RoutingRule>,
        desired: DesiredAssignment,
        observed: ObservedAssignment,
    ) -> Self {
        let state = match observed {
            ObservedAssignment::Unknown => ApplicationState::Unknown,
            ObservedAssignment::Route(id) if desired == DesiredAssignment::Strict(id) => {
                ApplicationState::Matches
            }
            ObservedAssignment::Route(_) => ApplicationState::PendingControlledRestart,
        };
        Self {
            configured,
            desired,
            observed,
            state,
        }
    }
}

pub struct ApplicationView<'a> {
    pub application: &'a Application,
    pub route: &'a Route,
}
impl ApplicationView<'_> {
    pub fn assignment(&self, observed: ObservedAssignment) -> Assignment {
        let rule = self.application.rule;
        let desired = if !rule.enabled {
            DesiredAssignment::RuleDisabled
        } else if !self.route.enabled {
            DesiredAssignment::RouteDisabled(rule.route_id)
        } else {
            DesiredAssignment::Strict(rule.route_id)
        };
        Assignment::new(Some(rule), desired, observed)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct RuleDiff<'a> {
    pub before: Option<&'a Application>,
    pub after: Option<&'a Application>,
}

impl Config {
    pub(crate) fn validate_applications(&self, routes: &BTreeSet<u32>) -> Result<()> {
        let mut ids = BTreeSet::new();
        let mut selectors = BTreeSet::new();
        let mut names = BTreeSet::new();
        if self.next_app_id == 0 {
            return Err(Error::Invalid("Некорректный счётчик ID приложений"));
        }
        for a in &self.applications {
            if !(1..self.next_app_id).contains(&a.id.0) || !ids.insert(a.id) {
                return Err(Error::Invalid("Конфликт ID приложения или next_app_id"));
            }
            validate_name(&a.name)?;
            if !names.insert(a.name.to_lowercase()) {
                return Err(Error::Invalid("Имя приложения уже используется"));
            }
            a.selector.validate()?;
            if !selectors.insert(&a.selector) {
                return Err(Error::Invalid("Селектор приложения уже используется"));
            }
            if !routes.contains(&a.rule.route_id) {
                return Err(Error::Invalid("Нет маршрута для приложения"));
            }
        }
        Ok(())
    }

    pub fn application(&self, name: &str) -> Result<&Application> {
        self.applications
            .iter()
            .find(|a| a.name == name)
            .ok_or(Error::Invalid("Приложение не найдено"))
    }

    pub fn application_view(&self, name: &str) -> Result<ApplicationView<'_>> {
        self.validate()?;
        self.view(self.application(name)?)
    }

    fn view<'a>(&'a self, application: &'a Application) -> Result<ApplicationView<'a>> {
        let route = self
            .routes
            .iter()
            .find(|r| r.id == application.rule.route_id)
            .ok_or(Error::Invalid("Нет маршрута для приложения"))?;
        Ok(ApplicationView { application, route })
    }

    pub fn application_views(&self, route: Option<&str>) -> Result<Vec<ApplicationView<'_>>> {
        self.validate()?;
        let filter = route
            .map(|name| self.route(name).map(|r| r.id))
            .transpose()?;
        let routes: BTreeMap<_, _> = self.routes.iter().map(|r| (r.id, r)).collect();
        Ok(self
            .applications
            .iter()
            .filter(|a| filter.is_none_or(|id| a.rule.route_id == id))
            .map(|a| ApplicationView {
                application: a,
                route: routes[&a.rule.route_id],
            })
            .collect())
    }

    pub fn assignment(
        &self,
        id: ApplicationId,
        observed: ObservedAssignment,
    ) -> Result<Assignment> {
        self.validate()?;
        if !(1..self.next_app_id).contains(&id.0) {
            return Err(Error::Invalid("Неизвестный ID приложения"));
        }
        let Some(application) = self.applications.iter().find(|a| a.id == id) else {
            return Ok(Assignment::new(None, DesiredAssignment::Removed, observed));
        };
        Ok(self.view(application)?.assignment(observed))
    }

    pub fn rule_diff<'a>(&'a self, next: &'a Self) -> Vec<RuleDiff<'a>> {
        let mut changes = BTreeMap::new();
        for app in &self.applications {
            changes.insert(
                app.id,
                RuleDiff {
                    before: Some(app),
                    after: None,
                },
            );
        }
        for app in &next.applications {
            changes
                .entry(app.id)
                .or_insert(RuleDiff {
                    before: None,
                    after: None,
                })
                .after = Some(app);
        }
        changes
            .into_values()
            .filter(|d| d.before != d.after)
            .collect()
    }

    pub(crate) fn edit_application(&mut self, change: AppChange<'_>) -> Result<()> {
        match change {
            AppChange::Add {
                name,
                route,
                selector,
            } => {
                let route_id = self.route(route)?.id;
                let id = ApplicationId(self.next_app_id);
                self.next_app_id = self
                    .next_app_id
                    .checked_add(1)
                    .ok_or(Error::Invalid("Исчерпаны ID приложений"))?;
                self.applications.push(Application {
                    id,
                    name: name.into(),
                    selector,
                    rule: RoutingRule {
                        route_id,
                        scope: Scope::ProcessTree,
                        enabled: true,
                    },
                });
            }
            AppChange::Rename(name, new) => self.app_mut(name)?.name = new.into(),
            AppChange::SetRoute(name, route) => {
                self.app_mut(name)?.rule.route_id = self.route(route)?.id
            }
            AppChange::Enable(name, enabled) => self.app_mut(name)?.rule.enabled = enabled,
            AppChange::Remove(name) => {
                let id = self.application(name)?.id;
                self.applications.retain(|a| a.id != id);
            }
        }
        Ok(())
    }

    fn app_mut(&mut self, name: &str) -> Result<&mut Application> {
        self.applications
            .iter_mut()
            .find(|a| a.name == name)
            .ok_or(Error::Invalid("Приложение не найдено"))
    }
}
