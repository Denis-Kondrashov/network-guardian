use crate::{codec, files, Change, Config, Error, History, Result, MAX_BYTES, VERSION};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Store {
    config_dir: PathBuf,
    state_dir: PathBuf,
}

// Keep the previous logical settings plus allocation fences even when the
// latest primary cannot be read. A rollback must never recycle a published ID.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Backup {
    version: u32,
    next_id: u32,
    revision: u64,
    next_app_id: u32,
    previous: Config,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyBackup {
    version: u32,
    next_id: u32,
    revision: u64,
    previous: codec::LegacyConfig,
}
const BACKUP_LIMIT: usize = MAX_BYTES * 2;

impl Store {
    pub fn new(config_dir: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            state_dir: state_dir.into(),
        }
    }
    /// Keep this handle for the lifetime of the profile's foreground owner.
    pub fn supervisor_lock(&self) -> Result<std::fs::File> {
        files::supervisor_lock(&self.config_dir)
    }

    pub fn config_path(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
    pub fn backup_path(&self) -> PathBuf {
        self.config_dir.join("backup.toml")
    }
    pub fn state_path(&self) -> PathBuf {
        self.state_dir.join("state.toml")
    }

    pub fn init(&self) -> Result<(Config, bool)> {
        let _lock = files::lock(&self.config_dir)?;
        let created = !files::exists(&self.config_path())?;
        let config = if created {
            if files::exists(&self.backup_path())? || files::exists(&self.state_path())? {
                return Err(Error::Invalid(
                    "Основной файл отсутствует, найдены прежние данные. Проверьте config restore --confirm"
                ));
            }
            files::directory(&self.state_dir)?;
            let config = Config::default();
            files::replace(&self.config_path(), config.to_toml()?.as_bytes())?;
            config
        } else {
            self.load()?
        };
        // The two files may live on different volumes. Resume an interrupted
        // initialization without replacing an existing diagnostic snapshot.
        if !files::exists(&self.state_path())? {
            files::directory(&self.state_dir)?;
            let history = History {
                version: crate::HISTORY_VERSION,
                config_revision: config.revision,
                routes: vec![],
            };
            files::replace(&self.state_path(), &codec::encode(&history, MAX_BYTES)?)?;
        }
        Ok((config, created))
    }

    /// A reader sees a single published version. It never repairs corrupt input.
    pub fn load(&self) -> Result<Config> {
        let bytes = files::read(&self.config_path(), MAX_BYTES)?.ok_or(Error::Missing)?;
        Config::from_toml(&bytes)
    }

    pub fn change(&self, change: Change<'_>) -> Result<Config> {
        self.update(None, change)
    }

    /// GUI callers can additionally reject edits based on a stale snapshot.
    pub fn update(&self, revision: Option<u64>, change: Change<'_>) -> Result<Config> {
        let _lock = files::lock(&self.config_dir)?;
        let old = self.load()?;
        if revision.is_some_and(|r| r != old.revision) {
            return Err(Error::Conflict);
        }
        let mut new = old.changed(change.clone())?;
        if new == old {
            return Ok(old);
        }
        if let Some((backup, _)) = self.backup()? {
            // A failed replacement can leave the backup one revision ahead.
            if old.revision < backup.revision {
                if old != backup.previous {
                    return Err(Error::Conflict);
                }
                // An interrupted publication and a returned old primary are
                // indistinguishable. Never reuse either reserved ID or revision.
                let mut reserved = old.clone();
                reserved.next_id = backup.next_id;
                reserved.next_app_id = backup.next_app_id;
                reserved.revision = backup.revision;
                new = reserved.changed(change)?;
            } else if old.next_id < backup.next_id || old.next_app_id < backup.next_app_id {
                return Err(Error::Invalid("Счётчик ID уменьшен"));
            }
        }
        let bytes = new.to_toml()?;
        self.rotate(old, &new)?;
        files::replace(&self.config_path(), bytes.as_bytes())?;
        Ok(new)
    }

    fn backup(&self) -> Result<Option<(Backup, Vec<u8>)>> {
        let Some(bytes) = files::read(&self.backup_path(), BACKUP_LIMIT)? else {
            return Ok(None);
        };
        let b: Backup = match codec::version(&bytes)? {
            1 => {
                let old: LegacyBackup = codec::decode(&bytes)?;
                debug_assert_eq!(old.version, 1);
                Backup {
                    version: VERSION,
                    next_id: old.next_id,
                    next_app_id: 1,
                    revision: old.revision,
                    previous: old.previous.migrate()?,
                }
            }
            VERSION => codec::decode(&bytes)?,
            v => return Err(Error::Version(v.into())),
        };
        b.previous.validate()?;
        if b.next_id < b.previous.next_id
            || b.next_id > crate::model::LAST_ID + 1
            || b.next_app_id < b.previous.next_app_id
            || b.revision <= b.previous.revision
            || b.revision > i64::MAX as u64
        {
            return Err(Error::Invalid("Повреждена резервная копия"));
        }
        Ok(Some((b, bytes)))
    }

    fn rotate(&self, previous: Config, new: &Config) -> Result<()> {
        let backup = Backup {
            version: VERSION,
            next_id: new.next_id,
            next_app_id: new.next_app_id,
            revision: new.revision,
            previous,
        };
        files::replace(&self.backup_path(), &codec::encode(&backup, BACKUP_LIMIT)?)
    }

    /// Explicit rollback. Keep a byte-for-byte copy of damaged input and
    /// refuse to downgrade a recognizable unsupported schema.
    pub fn restore(&self) -> Result<(Config, Option<PathBuf>)> {
        self.restore_with(files::replace)
    }

    fn restore_with(
        &self,
        publish: impl FnOnce(&std::path::Path, &[u8]) -> Result<()>,
    ) -> Result<(Config, Option<PathBuf>)> {
        let _lock = files::lock(&self.config_dir)?;
        let (backup, original) = self
            .backup()?
            .ok_or(Error::Invalid("Нет резервной копии"))?;
        let mut next = backup.previous;
        next.next_id = backup.next_id;
        next.next_app_id = backup.next_app_id;
        next.revision = backup.revision;
        let mut damaged = None;
        let mut previous = next.clone();
        if let Some(bytes) = files::read(&self.config_path(), MAX_BYTES)? {
            match Config::from_toml(&bytes) {
                Ok(current) => {
                    next.next_id = next.next_id.max(current.next_id);
                    next.next_app_id = next.next_app_id.max(current.next_app_id);
                    next.revision = next.revision.max(current.revision);
                    previous = current;
                }
                Err(e @ Error::Version(_)) => return Err(e),
                Err(_) => damaged = Some(files::preserve(&self.config_dir, "damaged", &bytes)?),
            }
        }
        next.bump()?;
        let text = next.to_toml()?;
        // During restore the backup is the only copy of the requested
        // settings. Keep it until the primary rename has actually happened.
        let saved = files::preserve(&self.config_dir, "rollback", &original)?;
        if let Err(e) = self.rotate(previous, &next) {
            if matches!(e, Error::Published(_)) {
                files::undo_rotation(&saved, &self.backup_path())?;
            } else {
                std::fs::remove_file(saved)?;
            }
            return Err(e);
        }
        let published = publish(&self.config_path(), text.as_bytes());
        match &published {
            // After the primary rename the rotated backup is the only
            // remaining copy of the settings we just replaced.
            Ok(()) | Err(Error::Published(_)) => {
                std::fs::remove_file(saved).map_err(Error::Published)?;
            }
            Err(_) => files::undo_rotation(&saved, &self.backup_path())?,
        }
        published?;
        Ok((next, damaged))
    }

    pub fn history(&self) -> Result<Option<History>> {
        let Some(bytes) = files::read(&self.state_path(), MAX_BYTES)? else {
            return Ok(None);
        };
        let version = codec::version(&bytes)?;
        if version != crate::HISTORY_VERSION {
            return Err(Error::Version(version.into()));
        }
        let h: History = codec::decode(&bytes)?;
        h.validate()?;
        Ok(Some(h))
    }

    /// Diagnostic only. Compare the expected previous snapshot under lock.
    pub fn save_history(&self, expected: Option<&History>, history: &History) -> Result<()> {
        let _lock = files::lock(&self.config_dir)?;
        let config = self.load()?;
        history.validate()?;
        if config.revision != history.config_revision || self.history()?.as_ref() != expected {
            return Err(Error::Conflict);
        }
        let ids: std::collections::BTreeSet<_> = config.routes.iter().map(|r| r.id).collect();
        if history.routes.iter().any(|r| !ids.contains(&r.id)) {
            return Err(Error::Invalid("Неизвестный ID в снимке"));
        }
        files::directory(&self.state_dir)?;
        files::replace(&self.state_path(), &codec::encode(history, MAX_BYTES)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io};

    #[test]
    fn interrupted_restore_keeps_both_versions_and_can_be_retried() {
        let dir = std::env::temp_dir().join(format!("ng-restore-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let store = Store::new(dir.join("config"), dir.join("state"));
        store.init().unwrap();
        let first = store.change(Change::Add("one")).unwrap();
        let latest = store.change(Change::Add("two")).unwrap();
        let before = fs::read(store.backup_path()).unwrap();
        let result =
            store.restore_with(|_, _| Err(io::Error::from(io::ErrorKind::StorageFull).into()));
        let primary = store.load().unwrap();
        let unchanged = fs::read(store.backup_path()).unwrap() == before;
        let restored = store.restore().unwrap().0;
        let reverse = store.restore().unwrap().0;
        fs::remove_dir_all(dir).unwrap();
        assert!(matches!(result, Err(Error::Io(_))));
        assert_eq!(primary, latest);
        assert_eq!(restored.routes, first.routes);
        assert_eq!(restored.next_id, latest.next_id);
        assert_eq!(reverse.routes, latest.routes);
        assert!(unchanged);
    }

    #[test]
    fn reported_error_after_primary_rename_keeps_the_reverse_backup() {
        let dir = std::env::temp_dir().join(format!("ng-published-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let store = Store::new(dir.join("config"), dir.join("state"));
        store.init().unwrap();
        let latest = store.change(Change::Add("one")).unwrap();
        let result = store.restore_with(|path, data| {
            files::replace(path, data)?;
            Err(Error::Published(io::ErrorKind::Interrupted.into()))
        });
        assert!(matches!(result, Err(Error::Published(_))));
        let current = store.load().unwrap();
        assert!(current.routes.is_empty());
        assert!(current.revision > latest.revision);
        assert_eq!(store.restore().unwrap().0.routes, latest.routes);
        assert!(fs::read_dir(dir.join("config")).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".rollback-")));
        fs::remove_dir_all(dir).unwrap();
    }
}
