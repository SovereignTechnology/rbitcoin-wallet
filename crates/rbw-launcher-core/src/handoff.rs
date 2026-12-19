//! The paths a client names in `backupwallet`, `exportwatchonlywallet` and `restorewallet`, which the launcher opens for
//! the wallet process of the call (`spec/06-security.md` SE-053, `spec/07-launcher.md` LA-205).
//!
//! A wallet process is confined to its own folders, and Core writes a backup wherever its client asks: so the launcher,
//! the one process that is not confined, opens the path and hands the process the descriptor over its control channel.
//! It does so on the edge's word alone (`file_open`, and the `file` of a `wallet_start` for a restore), never on a wallet
//! process's: those parse hostile data, and none of them gains a way to open a path. The launcher reads and writes no
//! byte of the file. What Core makes of what is there is the wallet process's: here a path is opened, or the system's
//! error and the step it came at are what the process is told.
//!
//! Only a regular file is handed. A file this process holds a lock on (the `.lock` of its directories) and a file of
//! the wallet's own (`wallet.dat` and its journal) are not opened for anyone: closing a descriptor of either in the
//! process that has it locked would drop the lock (`spec/06-security.md` SE-081).

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rbw_ipc::{FileAccess, FileStage};
use rustix::fs::{FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::files::holds_lock_on;

/// How many files made for an export the launcher remembers until the edge says what becomes of them. The edge has
/// one such call per wallet at a time and says it after each; the oldest is forgotten, and stays.
const MADE_AT_MOST: usize = 64;

/// The files of a wallet's folder that its process has open and locked (`spec/05-wallet-file-format.md` §2).
const OWN_FILES: [&str; 2] = ["wallet.dat", "wallet.dat-journal"];

/// Why there is no descriptor: the system's error, and where it came.
pub(crate) type Refusal = (Errno, FileStage);

/// The flags every open has: no descriptor survives an `exec`, a terminal does not become the launcher's, and a pipe
/// or a device does not hold the launcher's loop.
fn base_flags() -> OFlags {
    OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK
}

fn is_regular(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
}

/// `true` when the file is one no descriptor may be closed of: one this process has locked, or a file of the wallet's
/// own folder.
fn is_kept(stat: &Stat, folder: Option<&Path>) -> bool {
    let (dev, ino) = (stat.st_dev, stat.st_ino);
    if holds_lock_on(dev, ino) {
        return true;
    }
    folder.is_some_and(|folder| {
        OWN_FILES.iter().any(|name| {
            rustix::fs::stat(folder.join(name))
                .is_ok_and(|own| own.st_dev == dev && own.st_ino == ino)
        })
    })
}

/// Opens `path` as `access` says, for the process of the wallet in `folder`: a relative path is the launcher's working
/// directory's, as it is Core's. `made` is whether the open made the file.
pub(crate) fn open(
    path: &[u8],
    access: FileAccess,
    folder: Option<&Path>,
) -> Result<(OwnedFd, bool), Refusal> {
    let path = Path::new(OsStr::from_bytes(path));
    let at_status = |errno| (errno, FileStage::Status);
    let at_open = |errno| (errno, FileStage::Open);
    let looked = rustix::fs::stat(path);
    let (flags, made) = match access {
        // `fs::exists` and then `fs::copy_file`, which takes a regular file alone (`core:src/wallet/wallet.cpp:480`, `:512`).
        FileAccess::Read => {
            let stat = looked.map_err(at_status)?;
            if !is_regular(&stat) {
                return Err(at_open(Errno::INVAL));
            }
            (OFlags::RDONLY, false)
        }
        // SQLite's open, which makes the file when it is not there (`core:src/wallet/sqlite.cpp:359`).
        FileAccess::Write => match &looked {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Directory => {
                return Err(at_open(Errno::ISDIR));
            }
            Ok(stat) if !is_regular(stat) => return Err(at_open(Errno::INVAL)),
            _ => (OFlags::RDWR | OFlags::CREATE, looked.is_err()),
        },
        // `fs::exists` and then `std::ofstream` (`core:src/wallet/export.cpp:54-59`).
        FileAccess::Create => match looked {
            Ok(_) => return Err(at_status(Errno::EXIST)),
            Err(Errno::NOENT | Errno::NOTDIR) => {
                (OFlags::RDWR | OFlags::CREATE | OFlags::EXCL, true)
            }
            Err(errno) => return Err(at_status(errno)),
        },
    };
    if let Ok(stat) = &looked
        && is_kept(stat, folder)
    {
        return Err(at_open(Errno::BUSY));
    }
    let file =
        rustix::fs::open(path, flags | base_flags(), Mode::RUSR | Mode::WUSR).map_err(at_open)?;
    // The path may have come to name another file since it was looked at.
    let stat = rustix::fs::fstat(&file).map_err(at_open)?;
    if is_kept(&stat, folder) {
        // Its close would drop a lock of this process: it is never closed.
        std::mem::forget(file);
        return Err(at_open(Errno::BUSY));
    }
    if !is_regular(&stat) {
        return Err(at_open(Errno::INVAL));
    }
    // `Write` made the file only if nothing was there when it looked; `Create` always did.
    Ok((file, made && access != FileAccess::Read))
}

/// A file made for an export, until the edge says whether the call failed.
#[derive(Debug)]
struct Made {
    id: u64,
    path: PathBuf,
    dev: u64,
    ino: u64,
}

/// The files made for `exportwatchonlywallet` whose call has not ended.
#[derive(Debug, Default)]
pub(crate) struct MadeFiles(VecDeque<Made>);

impl MadeFiles {
    /// Remembers the file made at `path` for the request `id`.
    pub(crate) fn add(&mut self, id: u64, path: &[u8], file: &OwnedFd) {
        let Ok(stat) = rustix::fs::fstat(file) else {
            return;
        };
        if self.0.len() >= MADE_AT_MOST {
            self.0.pop_front();
        }
        self.0.push_back(Made {
            id,
            path: PathBuf::from(OsStr::from_bytes(path)),
            dev: stat.st_dev,
            ino: stat.st_ino,
        });
    }

    /// The call of request `id` has ended: when it failed, the file made for it goes, if the path still names it
    /// (`core:src/wallet/export.cpp:60-62`). The error is the removal's.
    pub(crate) fn close(&mut self, id: u64, remove: bool) -> io::Result<()> {
        let Some(at) = self.0.iter().position(|made| made.id == id) else {
            return Ok(());
        };
        let Some(made) = self.0.remove(at) else {
            return Ok(());
        };
        if !remove {
            return Ok(());
        }
        // Not followed: `O_EXCL` made the file at the path itself.
        match rustix::fs::lstat(&made.path) {
            Ok(stat) if stat.st_dev == made.dev && stat.st_ino == made.ino => {
                rustix::fs::unlink(&made.path).map_err(io::Error::from)
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::io::{Read, Write};

    use super::*;

    /// A directory that removes itself.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "rbw-handoff-{name}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn bytes(path: &Path) -> &[u8] {
        path.as_os_str().as_bytes()
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn a_backup_destination_is_made_or_opened_and_never_truncated() {
        let dir = TempDir::new("write");
        let new = dir.path("new.bak");
        let (file, made) = open(bytes(&new), FileAccess::Write, None).unwrap();
        assert!(made);
        assert_eq!(mode(&new), 0o600);
        std::fs::File::from(file).write_all(b"written").unwrap();
        assert_eq!(std::fs::read(&new).unwrap(), b"written");

        let (file, made) = open(bytes(&new), FileAccess::Write, None).unwrap();
        assert!(!made);
        // Not truncated: what is there is the wallet process's to look at.
        let mut there = Vec::new();
        std::fs::File::from(file).read_to_end(&mut there).unwrap();
        assert_eq!(there, b"written");

        assert_eq!(
            open(bytes(&dir.path("missing/w.bak")), FileAccess::Write, None).unwrap_err(),
            (Errno::NOENT, FileStage::Open)
        );
        assert_eq!(
            open(bytes(&dir.0), FileAccess::Write, None).unwrap_err(),
            (Errno::ISDIR, FileStage::Open)
        );
        assert!(!dir.path("missing").exists());
    }

    #[test]
    fn an_export_destination_must_not_be_there() {
        let dir = TempDir::new("create");
        let new = dir.path("export.dat");
        let (file, made) = open(bytes(&new), FileAccess::Create, None).unwrap();
        assert!(made);
        assert_eq!(mode(&new), 0o600);
        drop(file);
        for there in [new.as_path(), dir.0.as_path()] {
            assert_eq!(
                open(bytes(there), FileAccess::Create, None).unwrap_err(),
                (Errno::EXIST, FileStage::Status)
            );
        }
        assert_eq!(
            open(bytes(&dir.path("missing/x")), FileAccess::Create, None).unwrap_err(),
            (Errno::NOENT, FileStage::Open)
        );
        // A link to nothing: `fs::exists` finds nothing, and the open makes nothing through it.
        let link = dir.path("dangling");
        std::os::unix::fs::symlink(dir.path("nowhere"), &link).unwrap();
        assert_eq!(
            open(bytes(&link), FileAccess::Create, None).unwrap_err(),
            (Errno::EXIST, FileStage::Open)
        );
        assert!(!dir.path("nowhere").exists());
    }

    #[test]
    fn a_backup_to_restore_is_read_if_it_is_a_regular_file() {
        let dir = TempDir::new("read");
        let backup = dir.path("w.bak");
        std::fs::write(&backup, b"backup").unwrap();
        let link = dir.path("link");
        std::os::unix::fs::symlink(&backup, &link).unwrap();
        for path in [&backup, &link] {
            let (file, made) = open(bytes(path), FileAccess::Read, None).unwrap();
            assert!(!made);
            let mut there = Vec::new();
            std::fs::File::from(file).read_to_end(&mut there).unwrap();
            assert_eq!(there, b"backup");
        }
        assert_eq!(
            open(bytes(&dir.path("nothing")), FileAccess::Read, None).unwrap_err(),
            (Errno::NOENT, FileStage::Status)
        );
        assert_eq!(
            open(bytes(&dir.0), FileAccess::Read, None).unwrap_err(),
            (Errno::INVAL, FileStage::Open)
        );
        assert_eq!(
            open(bytes(&backup.join("x")), FileAccess::Read, None).unwrap_err(),
            (Errno::NOTDIR, FileStage::Status)
        );
    }

    #[test]
    fn a_pipe_is_not_waited_for_and_not_handed() {
        let dir = TempDir::new("fifo");
        let fifo = dir.path("fifo");
        rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
        for access in [FileAccess::Read, FileAccess::Write] {
            assert_eq!(
                open(bytes(&fifo), access, None).unwrap_err(),
                (Errno::INVAL, FileStage::Open)
            );
        }
    }

    #[test]
    fn the_wallets_own_files_are_not_handed_to_it() {
        let dir = TempDir::new("own");
        let folder = dir.path("w");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("wallet.dat"), b"db").unwrap();
        std::fs::write(folder.join("wallet.dat-journal"), b"j").unwrap();
        let hard = dir.path("hard");
        std::fs::hard_link(folder.join("wallet.dat"), &hard).unwrap();
        for path in [
            folder.join("wallet.dat"),
            folder.join("./wallet.dat-journal"),
            hard.clone(),
        ] {
            assert_eq!(
                open(bytes(&path), FileAccess::Write, Some(&folder)).unwrap_err(),
                (Errno::BUSY, FileStage::Open),
                "{path:?}"
            );
        }
        assert_eq!(std::fs::read(folder.join("wallet.dat")).unwrap(), b"db");
        // Another wallet's folder is no reason.
        assert!(open(bytes(&hard), FileAccess::Write, Some(&dir.0)).is_ok());
    }

    #[test]
    fn a_file_this_process_has_locked_is_not_opened() {
        let dir = TempDir::new("locked");
        let lock = crate::files::lock_directory(&dir.0).unwrap();
        let path = dir.path(".lock");
        assert_eq!(
            open(bytes(&path), FileAccess::Write, None).unwrap_err(),
            (Errno::BUSY, FileStage::Open)
        );
        drop(lock);
        assert!(open(bytes(&path), FileAccess::Write, None).is_ok());
    }

    #[test]
    fn a_made_file_goes_when_the_call_failed_and_only_then() {
        let dir = TempDir::new("made");
        let mut made = MadeFiles::default();
        let kept = dir.path("kept");
        let (file, _) = open(bytes(&kept), FileAccess::Create, None).unwrap();
        made.add(1, bytes(&kept), &file);
        let failed = dir.path("failed");
        let (file, _) = open(bytes(&failed), FileAccess::Create, None).unwrap();
        made.add(2, bytes(&failed), &file);
        let replaced = dir.path("replaced");
        let (file, _) = open(bytes(&replaced), FileAccess::Create, None).unwrap();
        made.add(3, bytes(&replaced), &file);
        std::fs::remove_file(&replaced).unwrap();
        std::fs::write(&replaced, b"somebody else's").unwrap();

        made.close(1, false).unwrap();
        made.close(2, true).unwrap();
        made.close(3, true).unwrap();
        // Unknown, or said before: nothing.
        made.close(2, true).unwrap();
        made.close(9, true).unwrap();
        assert!(kept.exists());
        assert!(!failed.exists());
        assert_eq!(std::fs::read(&replaced).unwrap(), b"somebody else's");
    }
}
