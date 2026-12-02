//! The files this process has open through SQLite, and reading files that are not (WF-177).
//!
//! SQLite's lock is a POSIX advisory lock: it belongs to the process and the file, and the close of **any** descriptor
//! of the file in this process drops it. `std` closes a `File` when it is dropped, `fs::copy` and `fs::read` open and
//! close one, so none of them may meet a `wallet.dat` that is loaded. Here is the one place of the crate that opens
//! a file that could be a `wallet.dat`, and the list of the ones that are open.
//!
//! What opens no descriptor: `fs::metadata`, `fs::symlink_metadata`, `fs::canonicalize`, `fs::read_dir` of the
//! directory, and `statfs` by path. SQLite's own connections are safe beside each other: the library keeps one list of
//! descriptors per file, and puts a close off until the last lock on it is gone.

use std::collections::BTreeSet;
use std::fs::{self, File, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::fs::{Mode, OFlags};
use rustix::process::{Flock, FlockOffsetType, FlockType, fcntl_getlk};

/// A file, whatever its path: its device and its inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileId {
    dev: u64,
    ino: u64,
}

impl FileId {
    /// The file these metadata are of.
    pub fn of(metadata: &Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }

    /// The file at `path`, symbolic links followed. `None` when there is none.
    pub fn at(path: &Path) -> io::Result<Option<Self>> {
        match fs::metadata(path) {
            Ok(metadata) => Ok(Some(Self::of(&metadata))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

static OPEN: Mutex<BTreeSet<FileId>> = Mutex::new(BTreeSet::new());

/// The list of open files, held. While it is, no other thread opens or registers one.
pub struct OpenFiles(MutexGuard<'static, BTreeSet<FileId>>);

/// Waits for the list.
pub fn open_files() -> OpenFiles {
    // The set is whole whatever a thread did while it held it.
    OpenFiles(OPEN.lock().unwrap_or_else(PoisonError::into_inner))
}

impl OpenFiles {
    /// Whether the file is on the list.
    pub fn contains(&self, id: FileId) -> bool {
        self.0.contains(&id)
    }

    /// Puts the file on the list. `None` when it is there already.
    pub fn register(&mut self, id: FileId) -> Option<Registration> {
        // Not `then_some`: a registration that is made is dropped when it is not wanted, and its end asks for the list,
        // which is held here.
        self.0.insert(id).then(|| Registration(id))
    }
}

/// A file is on the list for as long as this lives. Drop it after the connection.
pub struct Registration(FileId);

impl Registration {
    /// Which file it is.
    pub fn id(&self) -> FileId {
        self.0
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        open_files().0.remove(&self.0);
    }
}

/// Why a file was not read.
#[derive(Debug)]
pub enum PlainError {
    /// A connection of this process has it open.
    OpenHere,
    /// It is a directory, a pipe, a device.
    NotRegular,
    /// The system said no.
    Io(io::Error),
}

impl From<io::Error> for PlainError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Opens the file at `path` for reading, gives it to `read`, and closes it. Symbolic links are followed. A file on the
/// list is not opened, and the list is held until the descriptor is closed, so that no connection is opened meanwhile.
pub fn read_plain<T>(
    path: &Path,
    read: impl FnOnce(&mut File, &Metadata) -> io::Result<T>,
) -> Result<T, PlainError> {
    let open = open_files();
    let metadata = fs::metadata(path)?;
    if open.contains(FileId::of(&metadata)) {
        return Err(PlainError::OpenHere);
    }
    if !metadata.is_file() {
        return Err(PlainError::NotRegular);
    }
    // Between the two calls the path can come to mean a pipe (hence `NONBLOCK`), or a file on the list.
    let file = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let mut file = File::from(file);
    let metadata = file.metadata()?;
    if open.contains(FileId::of(&metadata)) {
        // A descriptor that is never closed drops no lock.
        std::mem::forget(file);
        return Err(PlainError::OpenHere);
    }
    if !metadata.is_file() {
        return Err(PlainError::NotRegular);
    }
    let result = read(&mut file, &metadata);
    drop(file);
    drop(open);
    Ok(result?)
}

/// Whether another process holds one of SQLite's locks on the file: the bytes from `PENDING_BYTE`
/// (crate:libsqlite3-sys-0.38.2/sqlite3/sqlite3.c:16718-16724). It asks and locks nothing. A lock of this process is not seen, and
/// the file must not be on the list.
pub fn is_locked(path: &Path) -> Result<bool, PlainError> {
    read_plain(path, |file, _| {
        let lock = Flock {
            start: 0x4000_0000,
            length: 512,
            pid: None,
            typ: FlockType::WriteLock,
            offset_type: FlockOffsetType::Set,
        };
        Ok(fcntl_getlk(&*file, &lock)?.is_some())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn a_registered_file_is_not_opened_and_is_found_under_every_name() {
        let dir = crate::testing::TempDir::new("files");
        let path = dir.path().join("a");
        fs::write(&path, b"bytes").expect("write");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        let hard = dir.path().join("hard");
        fs::hard_link(&path, &hard).expect("link");

        let read = |path: &Path| {
            read_plain(path, |file, _| {
                let mut text = String::new();
                file.read_to_string(&mut text)?;
                Ok(text)
            })
        };
        for name in [&path, &link, &hard] {
            assert_eq!(read(name).expect("read"), "bytes");
        }
        let id = FileId::at(&path).expect("stat").expect("there");
        let registration = open_files().register(id).expect("first");
        assert!(open_files().register(id).is_none());
        for name in [&path, &link, &hard] {
            assert!(matches!(read(name), Err(PlainError::OpenHere)));
        }
        drop(registration);
        assert_eq!(read(&path).expect("read"), "bytes");
        assert!(matches!(read(dir.path()), Err(PlainError::NotRegular)));
        assert!(matches!(
            read(&dir.path().join("missing")),
            Err(PlainError::Io(_))
        ));
    }

    /// A pipe would block an open for as long as nobody writes to it.
    #[test]
    fn a_pipe_is_not_opened() {
        let dir = crate::testing::TempDir::new("pipe");
        let path = dir.path().join("pipe");
        rustix::fs::mkfifoat(rustix::fs::CWD, &path, Mode::RUSR | Mode::WUSR).expect("mkfifo");
        assert!(matches!(
            read_plain(&path, |_, _| Ok(())),
            Err(PlainError::NotRegular)
        ));
    }
}
