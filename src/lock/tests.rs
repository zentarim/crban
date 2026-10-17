use super::*;
use std::fs;

#[test]
fn lock_path_appends_instance_to_sqlite_path() {
    let p = lock_path(Path::new("/var/lib/crban/ssh.db"), "sshd");
    assert_eq!(p, PathBuf::from("/var/lib/crban/ssh.db.sshd.lock"));
}

#[test]
fn lock_path_bare_filename_stays_relative() {
    let p = lock_path(Path::new("crban.db"), "sshd");
    assert_eq!(p, PathBuf::from("crban.db.sshd.lock"));
}

#[test]
fn acquire_and_release() {
    let dir = tempfile::tempdir().unwrap();
    let sqlite = dir.path().join("crban.db");
    let expected = lock_path(&sqlite, "sshd");
    let lock = InstanceLock::acquire(&sqlite, "sshd").unwrap();
    assert!(expected.exists());
    assert_eq!(expected, dir.path().join("crban.db.sshd.lock"));
    drop(lock);
    // File may remain; lock is released.
    assert!(expected.exists());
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
    let _a = InstanceLock::acquire(&sqlite, "sshd").unwrap();
    let _b = InstanceLock::acquire(&sqlite, "nginx").unwrap();
    assert_ne!(lock_path(&sqlite, "sshd"), lock_path(&sqlite, "nginx"));
}

#[test]
fn same_instance_name_on_different_ledgers_does_not_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("ssh.db");
    let b = dir.path().join("ssh-daily.db");
    let _a = InstanceLock::acquire(&a, "ssh").unwrap();
    let _b = InstanceLock::acquire(&b, "ssh").unwrap();
    assert_ne!(lock_path(&a, "ssh"), lock_path(&b, "ssh"));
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
    let _lock = InstanceLock::acquire(&sqlite, "sshd").unwrap();
    let meta = fs::metadata(lock_path(&sqlite, "sshd")).unwrap();
    assert!(meta.is_file());
}
