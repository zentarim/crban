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
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn lock_path_uses_sqlite_parent() {
        let p = lock_path(Path::new("/var/lib/crban/crban.db"), "sshd");
        assert_eq!(p, PathBuf::from("/var/lib/crban/crban-sshd.lock"));
    }

    #[test]
    fn lock_path_bare_filename_uses_dot() {
        let p = lock_path(Path::new("crban.db"), "sshd");
        assert_eq!(p, PathBuf::from("./crban-sshd.lock"));
    }

    #[test]
    fn acquire_and_release() {
        let dir = tempfile::tempdir().unwrap();
        let sqlite = dir.path().join("crban.db");
        let lock = InstanceLock::acquire(&sqlite, "sshd").unwrap();
        assert!(lock.path().exists());
        assert_eq!(lock.path(), dir.path().join("crban-sshd.lock"));
        drop(lock);
        // File may remain; lock is released.
        assert!(dir.path().join("crban-sshd.lock").exists());
    }

    #[test]
    fn second_acquire_fails_while_held() {
        let dir = tempfile::tempdir().unwrap();
        let sqlite = dir.path().join("crban.db");
        let _first = InstanceLock::acquire(&sqlite, "sshd").unwrap();
        let err = InstanceLock::acquire(&sqlite, "sshd").unwrap_err();
        assert!(matches!(err, LockError::Held { .. }), "got {err:?}");
    }

    #[test]
    fn different_instances_do_not_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let sqlite = dir.path().join("crban.db");
        let a = InstanceLock::acquire(&sqlite, "sshd").unwrap();
        let b = InstanceLock::acquire(&sqlite, "nginx").unwrap();
        assert_ne!(a.path(), b.path());
    }

    #[test]
    fn missing_parent_dir_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope").join("crban.db");
        // Ensure parent of lock path does not exist.
        assert!(!missing.parent().unwrap().exists());
        let err = InstanceLock::acquire(&missing, "sshd").unwrap_err();
        assert!(matches!(err, LockError::Io { .. }), "got {err:?}");
    }

    #[test]
    fn reacquire_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        let sqlite = dir.path().join("crban.db");
        let first = InstanceLock::acquire(&sqlite, "sshd").unwrap();
        drop(first);
        let _second = InstanceLock::acquire(&sqlite, "sshd").unwrap();
    }

    #[test]
    fn lock_file_created_empty() {
        let dir = tempfile::tempdir().unwrap();
        let sqlite = dir.path().join("crban.db");
        let lock = InstanceLock::acquire(&sqlite, "sshd").unwrap();
        let meta = fs::metadata(lock.path()).unwrap();
        assert!(meta.is_file());
    }
}
