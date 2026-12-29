//! File replacement within a trusted user directory. The stable lock file
//! is separate from each replaceable inode.
use crate::{Error, Result};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

pub fn directory(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)?;
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(Error::Invalid("Недопустимый каталог хранилища"));
    }
    Ok(())
}

fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true);
    #[cfg(unix)]
    o.mode(0o600);
    o
}

pub fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(Error::Invalid(
            "Ожидается обычный файл без символических ссылок",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn lock_file(dir: &Path, filename: &str) -> Result<File> {
    directory(dir)?;
    let name = dir.join(filename);
    exists(&name)?;
    Ok(options().read(true).create(true).open(name)?)
}

pub fn supervisor_lock(dir: &Path) -> Result<File> {
    let file = lock_file(dir, "supervisor.lock")?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            Err(Error::Invalid("Профиль уже занят работающим Supervisor"))
        }
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

pub fn lock(dir: &Path) -> Result<File> {
    let f = lock_file(dir, "store.lock")?;
    let start = Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(TryLockError::Error(e)) => return Err(e.into()),
            Err(TryLockError::WouldBlock) => {
                if start.elapsed() >= Duration::from_secs(3) {
                    return Err(Error::Invalid("Хранилище занято. Повторите команду позже"));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

pub fn read(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    if !exists(path)? {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::Invalid("Превышен допустимый размер файла"));
    }
    Ok(Some(bytes))
}

fn unique(dir: &Path, kind: &str) -> Result<(PathBuf, File)> {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    for _ in 0..128 {
        let path = dir.join(format!(
            ".{kind}-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        match options().create_new(true).open(&path) {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::Invalid("Не удалось выделить временный файл"))
}

fn sync(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

pub fn preserve(dir: &Path, kind: &str, data: &[u8]) -> Result<PathBuf> {
    let (path, mut file) = unique(dir, kind)?;
    let save = || -> io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        verify(&path, data)?;
        sync(dir)
    };
    if let Err(e) = save() {
        let _ = fs::remove_file(&path);
        return Err(e.into());
    }
    Ok(path)
}

// The caller holds store.lock. Roll back by rename even when a new
// temporary file could no longer be written (e.g. disk full).
pub fn undo_rotation(saved: &Path, backup: &Path) -> Result<()> {
    fs::rename(saved, backup).map_err(|e| {
        Error::Published(io::Error::new(
            e.kind(),
            format!(
                "Не удалось вернуть backup.toml. Копия в {} ({e})",
                saved.display()
            ),
        ))
    })?;
    sync(backup.parent().ok_or(Error::Invalid("Не указан каталог"))?).map_err(Error::Published)
}

pub fn replace(path: &Path, data: &[u8]) -> Result<()> {
    write_then_publish(path, data, || Ok(()))
}

fn write_then_publish(
    path: &Path,
    data: &[u8],
    before_rename: impl FnOnce() -> io::Result<()>,
) -> Result<()> {
    let dir = path.parent().ok_or(Error::Invalid("Не указан каталог"))?;
    exists(path)?;
    let (temp, mut file) = unique(dir, "pending")?;
    let write = || -> io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        verify(&temp, data)?;
        before_rename()?;
        fs::rename(&temp, path)
    };
    if let Err(e) = write() {
        let _ = fs::remove_file(&temp);
        return Err(e.into());
    }
    sync(dir)
        .and_then(|_| verify(path, data))
        .map_err(Error::Published)
}

fn verify(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut actual = Vec::new();
    File::open(path)?
        .take(data.len() as u64 + 1)
        .read_to_end(&mut actual)?;
    if actual != data {
        return Err(io::Error::other("Содержимое файла изменилось"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interrupted_replace_preserves_old_file_and_unrelated_temps() {
        let (path, mut file) = unique(&std::env::temp_dir(), "ng-interruption").unwrap();
        file.write_all(b"old").unwrap();
        drop(file);
        assert!(
            write_then_publish(&path, b"new", || Err(io::ErrorKind::Interrupted.into())).is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"old");
        fs::remove_file(path).unwrap();
    }
}
