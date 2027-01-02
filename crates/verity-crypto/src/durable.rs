//! Replacing a file whole.
//!
//! A file is written beside its place and renamed over it, so that whoever reads it finds the
//! one before or the new one, and never a part. Whether it is still the new one after the
//! power went is another matter: the bytes and the name reach the disk separately, and each
//! only when it is asked to. What must not be forgotten takes both, and the record of which
//! one-time keys have signed is that.

use std::fs;
use std::io::{self, Write as _};
use std::path::Path;

/// What a replaced file is to outlast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outlasts {
    /// The process: it costs no wait for the disk. After a power cut the file may be the one
    /// before, or empty.
    Process,
    /// A power cut, from the moment [`replace`] returns.
    PowerCut,
}

/// What [`replace`] asks of a file system, so that a test can have any of it fail, or have
/// the power go in between.
pub trait Disk: core::fmt::Debug + Send + Sync {
    /// Creates the file or empties it, and writes `bytes`.
    ///
    /// # Errors
    ///
    /// The system's.
    fn write(&self, file: &Path, bytes: &[u8]) -> io::Result<()>;

    /// Waits until the bytes of a file, or the names in a directory, are on the disk.
    ///
    /// # Errors
    ///
    /// The system's.
    fn sync(&self, path: &Path) -> io::Result<()>;

    /// Gives a file another name, in place of the file that had it.
    ///
    /// # Errors
    ///
    /// The system's.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
}

/// The file system.
#[derive(Debug, Clone, Copy)]
pub struct Os;

impl Disk for Os {
    fn write(&self, file: &Path, bytes: &[u8]) -> io::Result<()> {
        fs::File::create(file)?.write_all(bytes)
    }

    fn sync(&self, path: &Path) -> io::Result<()> {
        fs::File::open(path)?.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }
}

/// Puts a file with `bytes` in the place of `path`.
///
/// # Errors
///
/// The first step that failed. The file is the one before or the new one then, and which of
/// them it is after a power cut is not known.
pub fn replace(disk: &dyn Disk, path: &Path, bytes: &[u8], outlasts: Outlasts) -> io::Result<()> {
    let mut beside = path.as_os_str().to_owned();
    beside.push(".tmp");
    let beside = Path::new(&beside);
    disk.write(beside, bytes)?;
    if outlasts == Outlasts::Process {
        return disk.rename(beside, path);
    }
    // The bytes before the name, or the name may come to stand for an empty file. Then the
    // name, which is the directory's.
    disk.sync(beside)?;
    disk.rename(beside, path)?;
    disk.sync(directory_of(path))
}

fn directory_of(path: &Path) -> &Path {
    path.parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Notes what it is asked, and refuses the step of that number.
    #[derive(Debug, Default)]
    struct Noted {
        steps: Mutex<Vec<String>>,
        refused: Option<usize>,
    }

    impl Noted {
        fn note(&self, step: String) -> io::Result<()> {
            let mut steps = self.steps.lock().expect("one thread");
            steps.push(step);
            if self.refused == Some(steps.len()) {
                return Err(io::Error::other("refused"));
            }
            Ok(())
        }
    }

    impl Disk for Noted {
        fn write(&self, file: &Path, bytes: &[u8]) -> io::Result<()> {
            self.note(format!("write {} of {}", bytes.len(), file.display()))
        }
        fn sync(&self, path: &Path) -> io::Result<()> {
            self.note(format!("sync {}", path.display()))
        }
        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.note(format!("rename {} {}", from.display(), to.display()))
        }
    }

    const STEPS: [&str; 4] = [
        "write 3 of keys/record.tmp",
        "sync keys/record.tmp",
        "rename keys/record.tmp keys/record",
        "sync keys",
    ];

    #[test]
    fn should_sync_the_bytes_before_the_name_and_the_name_before_it_returns() {
        let disk = Noted::default();
        replace(&disk, Path::new("keys/record"), b"new", Outlasts::PowerCut).expect("written");
        assert_eq!(*disk.steps.lock().expect("one thread"), STEPS);
    }

    #[test]
    fn should_stop_at_the_step_that_fails_and_say_so() {
        for refused in 1..=STEPS.len() {
            let disk = Noted {
                refused: Some(refused),
                ..Noted::default()
            };
            let result = replace(&disk, Path::new("keys/record"), b"new", Outlasts::PowerCut);
            assert!(result.is_err());
            assert_eq!(*disk.steps.lock().expect("one thread"), STEPS[..refused]);
        }
    }

    #[test]
    fn should_not_wait_for_the_disk_for_what_need_not_outlast_a_power_cut() {
        let disk = Noted::default();
        replace(&disk, Path::new("keys/record"), b"new", Outlasts::Process).expect("written");
        assert_eq!(
            *disk.steps.lock().expect("one thread"),
            [STEPS[0], STEPS[2]]
        );
    }

    #[test]
    fn should_sync_the_working_directory_when_the_path_names_none() {
        let disk = Noted::default();
        replace(&disk, Path::new("record"), b"new", Outlasts::PowerCut).expect("written");
        assert_eq!(disk.steps.lock().expect("one thread")[3], "sync .");
    }

    #[test]
    fn should_replace_a_file_and_leave_nothing_beside_it() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("record");
        for outlasts in [Outlasts::Process, Outlasts::PowerCut] {
            for bytes in [&b"a long one"[..], b"short"] {
                replace(&Os, &path, bytes, outlasts).expect("written");
                assert_eq!(fs::read(&path).expect("there"), bytes);
                let files = fs::read_dir(directory.path()).expect("a directory");
                assert_eq!(files.count(), 1);
            }
        }
    }
}
