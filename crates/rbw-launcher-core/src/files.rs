//! The launcher's own files in the data directory: Core's directory lock and the pid file
//! (`spec/07-launcher.md` section 6, LA-005, LA-101).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rustix::fs::{FlockOperation, fcntl_lock};

/// An OS error as Core words it: the `strerror` text and the number in brackets.
///
/// Port of `SysErrorString` (`core:src/util/syserror.cpp:18`).
pub fn sys_error_string(error: &io::Error) -> String {
    let text = error.to_string();
    match error.raw_os_error() {
        // Rust words an OS error as the text and ` (os error N)`.
        Some(code) => {
            let suffix = format!(" (os error {code})");
            format!("{} ({code})", text.strip_suffix(&suffix).unwrap_or(&text))
        }
        None => text,
    }
}

/// Why a directory could not be locked (`util::LockResult`, `core:src/util/fs_helpers.h:99`).
#[derive(Debug)]
pub enum LockError {
    /// `ErrorWrite`: the lock file could not be created or opened for appending. Core's text is
    /// `Cannot write to directory '%s'; check permissions.` (`core:src/init.cpp:1235`).
    Write,
    /// `ErrorLock`: the file could not be opened read-write or another process holds the lock. Core's
    /// text is `Cannot obtain a lock on directory %s. %s is probably already running.`
    /// (`core:src/init.cpp:1237`); this is the reason it logs first, as [`sys_error_string`] words it.
    Lock(String),
}

/// A held lock on a directory. The lock lasts as long as this value, which owns the only descriptor the
/// process ever has on the lock file: closing any other one would drop a POSIX lock (LA-101).
#[derive(Debug)]
pub struct DirLock {
    _file: File,
    /// The lock file's device and inode, on [`LOCKED`] while this lives.
    id: (u64, u64),
}

/// The files this process holds a POSIX lock on, by device and inode: the `.lock` of each [`DirLock`]. A path a client
/// names is opened by this process for a wallet process (`spec/06-security.md` SE-053) and closed again, and the close
/// of any descriptor of such a file would drop the lock: [`holds_lock_on`] is asked first.
static LOCKED: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// Whether this process holds a lock on the file of this device and inode.
pub(crate) fn holds_lock_on(dev: u64, ino: u64) -> bool {
    LOCKED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&(dev, ino))
}

impl Drop for DirLock {
    fn drop(&mut self) {
        let mut locked = LOCKED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = locked.iter().position(|id| *id == self.id) {
            locked.swap_remove(at);
        }
    }
}

/// Locks `dir` as Core does: `.lock` in it is created if missing by opening it for appending, then opened
/// read-write and locked whole with a POSIX `fcntl(F_SETLK)` write lock, without waiting (LA-101). A real
/// `bitcoind` started on a directory the launcher holds fails on this lock, and the reverse.
///
/// Port of `util::LockDirectory` (`core:src/util/fs_helpers.cpp:53`) with `fsbridge::FileLock`
/// (`core:src/util/fs.cpp:45`). Call it once per directory: the first open and close happen before this
/// process holds the lock, as in Core, and nothing opens the file again afterwards.
pub fn lock_directory(dir: &Path) -> Result<DirLock, LockError> {
    let path = dir.join(".lock");
    // Create empty lock file if it doesn't exist.
    if OpenOptions::new()
        .append(true)
        .create(true)
        .open(&path)
        .is_err()
    {
        return Err(LockError::Write);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|error| LockError::Lock(sys_error_string(&error)))?;
    fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive)
        .map_err(|errno| LockError::Lock(sys_error_string(&io::Error::from(errno))))?;
    // The lock is held whatever this says: a file whose identity is unknown is one a client cannot name either.
    let id = file
        .metadata()
        .map(|metadata| (metadata.dev(), metadata.ino()))
        .unwrap_or_default();
    LOCKED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(id);
    Ok(DirLock { _file: file, id })
}

/// The pid file this process wrote (`g_generated_pid`, `core:src/init.cpp:195`).
#[derive(Debug)]
pub struct PidFile {
    path: PathBuf,
}

impl PidFile {
    /// Writes the launcher's own pid and a newline to `path`, creating or emptying the file (LA-005). The
    /// error is the reason of Core's `Unable to create the PID file '%s': %s`.
    ///
    /// Port of `CreatePidFile` (`core:src/init.cpp:202`).
    pub fn create(path: &Path) -> Result<PidFile, String> {
        let mut file = File::create(path).map_err(|error| sys_error_string(&error))?;
        // Core does not look at the result of the write either.
        let _ = writeln!(file, "{}", std::process::id());
        Ok(PidFile {
            path: path.to_path_buf(),
        })
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the file. The error is the reason of Core's warning
    /// `Unable to remove PID file (%s): %s`.
    ///
    /// Port of `RemovePidFile` (`core:src/init.cpp:220`).
    pub fn remove(self) -> Result<(), String> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err("File does not exist".to_owned())
            }
            Err(error) => {
                let text = sys_error_string(&error);
                // `error.message()` is the text without the number.
                let end = text.rfind(" (").unwrap_or(text.len());
                Err(text.get(..end).unwrap_or(&text).to_owned())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_errors_are_worded_as_core_words_them() {
        // core:src/util/syserror.cpp:34
        let error = io::Error::from_raw_os_error(13);
        assert_eq!(sys_error_string(&error), "Permission denied (13)");
        let error = io::Error::from_raw_os_error(11);
        assert_eq!(
            sys_error_string(&error),
            "Resource temporarily unavailable (11)"
        );
    }
}
