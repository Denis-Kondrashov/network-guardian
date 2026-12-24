//! Linux placement only. The portable store accepts explicit directories.
use guardian_config::Store;
use std::{
    env, io,
    path::{Component, PathBuf},
};

fn base(key: &str, fallback: &str) -> io::Result<PathBuf> {
    let path = env::var_os(key)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(fallback))
        })
        .ok_or_else(|| io::Error::other(format!("Не задан абсолютный путь {key} или HOME")))?;
    let app = path.join("network-guardian");
    if app.components().any(|part| part == Component::ParentDir) {
        return Err(io::Error::other("Путь XDG содержит .."));
    }
    // Check even a not-yet-created directory through its nearest real ancestor.
    for ancestor in app.ancestors() {
        match ancestor.canonicalize() {
            Ok(real) => {
                for parent in real.ancestors() {
                    let git = parent.join(".git");
                    if git.is_file() || git.join("HEAD").try_exists()? {
                        return Err(io::Error::other("Каталог XDG внутри репозитория Git"));
                    }
                }
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(app)
}

pub fn user_store() -> io::Result<Store> {
    Ok(Store::new(
        base("XDG_CONFIG_HOME", ".config")?,
        base("XDG_STATE_HOME", ".local/state")?,
    ))
}
