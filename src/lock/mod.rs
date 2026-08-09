//! Per-Instance exclusive file lock (SPEC §10 / ADR-0004).

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use thiserror::Error;

/// Errors acquiring the Instance file lock.
#[derive(Debug, Error)]
pub enum LockError {
    #[error("failed to create or open lock file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Instance lock held: {path}")]
    Held { path: PathBuf },
    #[error("failed to flock {path}: {errno}")]
    Flock { path: PathBuf, errno: Errno },
}

/// Compute the lock path: `{dir(sqlite_path)}/crban-<instance_name>.lock`.
pub fn lock_path(sqlite_path: &Path, instance_name: &str) -> PathBuf {
    let dir = sqlite_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(format!("crban-{instance_name}.lock"))
}

/// Held exclusive non-blocking flock; unlocks on drop.
#[derive(Debug)]
pub struct InstanceLock {
    path: PathBuf,
    _guard: Flock<File>,
}

impl InstanceLock {
    /// Acquire an exclusive non-blocking lock for this Instance.
    ///
    /// Fails if the lock is already held or the lock file cannot be created.
    pub fn acquire(sqlite_path: &Path, instance_name: &str) -> Result<Self, LockError> {
        let path = lock_path(sqlite_path, instance_name);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|source| LockError::Io {
                path: path.clone(),
                source,
            })?;

        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(guard) => Ok(Self {
                path,
                _guard: guard,
            }),
            Err((_file, Errno::EWOULDBLOCK)) => Err(LockError::Held { path }),
            Err((_file, errno)) => Err(LockError::Flock { path, errno }),
        }
    }

    /// Path of the lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests;
