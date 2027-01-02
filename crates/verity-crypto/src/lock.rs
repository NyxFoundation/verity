//! Keeping a second process off what signs.
//!
//! A one-time key signs once, and what sees to that is the process that holds it: its record,
//! or its duty loop. Two processes with the same keys each see to it alone, and sign twice. So
//! a process locks what it signs with before it reads it, and one that finds the lock taken
//! does not start.
//!
//! The lock is the system's (`flock`), on the file and not on its name. It goes with the
//! process however that ends, so there is none to clear after a crash, and the file says
//! nothing about whether it is held. It reaches as far as the file system carries it, and a
//! copy of the file is another file (`docs/src/getting-started/validator-keys.md`).

use core::fmt;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// A file no other process can lock while this is held.
#[derive(Debug)]
pub struct FileLock {
    _file: File,
}

impl FileLock {
    /// Locks the file at `path`, which has to be one that nothing replaces: a lock stays with
    /// the file it was taken on, not with the name.
    ///
    /// # Errors
    ///
    /// [`LockError`]. It does not wait for a lock that is taken.
    pub fn of(path: &Path) -> Result<Self, LockError> {
        // NFS gives an exclusive lock only to who may write; keys are often read-only.
        let file = match OpenOptions::new().read(true).write(true).open(path) {
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                ) =>
            {
                File::open(path)
            }
            opened => opened,
        };
        Self::take(path, file)
    }

    /// Locks `<path>.lock`, for a file that is replaced ([`crate::durable`]). It is created when
    /// it is not there and never removed: who removes it lets a second process lock another.
    ///
    /// # Errors
    ///
    /// [`LockError`]. It does not wait for a lock that is taken.
    pub fn beside(path: &Path) -> Result<Self, LockError> {
        let mut beside = path.as_os_str().to_owned();
        beside.push(".lock");
        let beside = Path::new(&beside);
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(beside);
        Self::take(beside, file)
    }

    fn take(path: &Path, file: std::io::Result<File>) -> Result<Self, LockError> {
        let unlockable = |error: std::io::Error| LockError::Unlockable {
            path: path.to_path_buf(),
            reason: error.to_string(),
        };
        let file = file.map_err(unlockable)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(LockError::InUse {
                path: path.to_path_buf(),
            }),
            Err(TryLockError::Error(error)) => Err(unlockable(error)),
        }
    }
}

/// A file could not be locked. Whoever wanted to sign with it must not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// Another process holds it.
    InUse {
        /// The file that is locked.
        path: PathBuf,
    },
    /// The file cannot be opened, or its file system has no locks.
    Unlockable {
        /// The file that was to be locked.
        path: PathBuf,
        /// The operating system's reason, rendered.
        reason: String,
    },
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InUse { path } => write!(
                f,
                "{} is locked by another process that signs with these keys; two of them would \
                 use a one-time key twice. Stop the other one: the lock goes with it, and \
                 removing the file does not release it",
                path.display()
            ),
            Self::Unlockable { path, reason } => write!(
                f,
                "cannot lock {}, and without a lock a second process could sign with the same \
                 keys: {reason}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for LockError {}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::durable::{self, Outlasts};

    fn in_use(result: Result<FileLock, LockError>) -> bool {
        matches!(result, Err(LockError::InUse { .. }))
    }

    #[test]
    fn should_refuse_a_second_holder_until_the_first_is_gone() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let keys = directory.path().join("keys");
        fs::write(&keys, "a key").expect("written");

        for lock in [FileLock::of, FileLock::beside] {
            let held = lock(&keys).expect("free");
            assert!(in_use(lock(&keys)));
            drop(held);
            lock(&keys).expect("free again, with the file still there");
        }
        assert_eq!(fs::read(&keys).expect("there"), b"a key");
    }

    #[test]
    fn should_hold_what_is_beside_a_file_when_the_file_is_replaced() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let record = directory.path().join("record");
        let _held = FileLock::beside(&record).expect("free, and no record yet");
        for bytes in [b"1", b"2"] {
            durable::replace(&durable::Os, &record, bytes, Outlasts::Process).expect("written");
            assert!(in_use(FileLock::beside(&record)));
        }
    }

    #[test]
    fn should_lock_a_file_it_may_only_read() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let keys = directory.path().join("keys");
        fs::write(&keys, "a key").expect("written");
        let mut permissions = fs::metadata(&keys).expect("there").permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&keys, permissions).expect("read-only");

        let _held = FileLock::of(&keys).expect("free");
        assert!(in_use(FileLock::of(&keys)));
    }

    #[test]
    fn should_say_which_file_and_why_when_there_is_nothing_to_lock() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let missing = directory.path().join("missing").join("keys");
        for lock in [FileLock::of, FileLock::beside] {
            let error = lock(&missing).expect_err("there is no directory");
            assert!(matches!(error, LockError::Unlockable { .. }));
            let said = error.to_string();
            assert!(said.contains(&*missing.to_string_lossy()), "{said}");
        }
    }
}
