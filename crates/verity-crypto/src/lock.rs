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
        let file = open(path, OpenOptions::new().read(true).write(true));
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
        let mut create = OpenOptions::new();
        create.write(true).create(true).truncate(false);
        Self::take(beside, open(beside, &create))
    }

    fn take(path: &Path, file: std::io::Result<File>) -> Result<Self, LockError> {
        let file = file.map_err(|error| LockError::unlockable(path, &error))?;
        let locked = file.try_lock();
        Self::held(path, file, locked)
    }

    /// What `locked` makes of `file`: a lock only when it is one. A file system that cannot
    /// lock says so, and a node on it has nothing that keeps a second one away.
    fn held(path: &Path, file: File, locked: Result<(), TryLockError>) -> Result<Self, LockError> {
        match locked {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(LockError::InUse {
                path: path.to_path_buf(),
            }),
            Err(TryLockError::Error(error)) => Err(LockError::unlockable(path, &error)),
        }
    }
}

/// Opens `path` with `options`, which ask to write: NFS gives an exclusive lock only to who
/// may. Everywhere else reading is enough, and a file is often no more than readable: keys
/// that are mounted read-only, or a lock file that another user made.
fn open(path: &Path, options: &OpenOptions) -> std::io::Result<File> {
    match options.open(path) {
        Err(refused)
            if matches!(
                refused.kind(),
                ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            // The reason is why it cannot be written, not that it is not there either.
            File::open(path).map_err(|_| refused)
        }
        opened => opened,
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

impl LockError {
    fn unlockable(path: &Path, error: &std::io::Error) -> Self {
        Self::Unlockable {
            path: path.to_path_buf(),
            reason: error.to_string(),
        }
    }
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

    fn make_read_only(path: &Path) {
        let mut permissions = fs::metadata(path).expect("there").permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions).expect("read-only");
    }

    /// Keys on a read-only mount, and a lock file that a node of another user left.
    #[test]
    fn should_lock_a_file_it_may_only_read() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let keys = directory.path().join("keys");
        fs::write(&keys, "a key").expect("written");
        drop(FileLock::beside(&keys).expect("free"));
        make_read_only(&keys);
        make_read_only(&directory.path().join("keys.lock"));

        for lock in [FileLock::of, FileLock::beside] {
            let _held = lock(&keys).expect("free");
            assert!(in_use(lock(&keys)));
        }
    }

    #[test]
    fn should_say_that_a_lock_file_cannot_be_made_when_it_cannot() {
        let directory = tempfile::tempdir().expect("temporary directory");
        make_read_only(directory.path());
        let error = FileLock::beside(&directory.path().join("record")).expect_err("no lock file");
        let said = error.to_string();
        assert!(said.contains("Permission denied"), "{said}");
    }

    /// What `flock` answers where there are no locks, or nobody to keep them.
    #[test]
    fn should_not_hold_a_file_whose_file_system_cannot_lock() {
        const EINTR: i32 = 4;
        const ENOLCK: i32 = 37;
        const ENOSYS: i32 = 38;
        const EOPNOTSUPP: i32 = 95;
        let directory = tempfile::tempdir().expect("temporary directory");
        let keys = directory.path().join("keys");
        fs::write(&keys, "a key").expect("written");
        for code in [EINTR, ENOLCK, ENOSYS, EOPNOTSUPP] {
            let error = std::io::Error::from_raw_os_error(code);
            let file = File::open(&keys).expect("there");
            let held = FileLock::held(&keys, file, Err(TryLockError::Error(error)));
            assert!(
                matches!(&held, Err(LockError::Unlockable { path, .. }) if *path == keys),
                "{held:?}"
            );
        }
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
