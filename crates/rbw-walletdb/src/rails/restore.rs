//! What `RestoreWallet` does with files before it loads the wallet (`core:src/wallet/wallet.cpp:459-535`, WF-007).
//!
//! The backup is copied byte for byte and SQLite never sees it. The copy is then opened like any file that another program
//! wrote: [`super::make_database`] looks at its header and audits a copy of it (WF-170, WF-173) before SQLite gets the file.
//!
//! A wallet process may not open the client's path: the launcher opens it and hands the process the file, or the error
//! (`spec/06-security.md` SE-053). [`Backup`] is either.

use std::fs::{self, DirBuilder, File, Metadata};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::io::Errno;
use zeroize::Zeroizing;

use super::{
    Rails, SIDECAR_FILE, SIDECAR_TEMPORARY, Sidecar, copies, create_private, missing, rail,
    real_file, sync_dir,
};
use crate::dir::{DATA_FILE, exists, filesystem_error, filesystem_error_of_two, is_not_found};
use crate::error::{DatabaseError, DatabaseStatus, Rail};
use crate::files::{FileId, Handed, PlainError, read_handed, read_plain};
use crate::path::{os_text, path_text};
use crate::sqlite::{Database, JOURNAL_FILE, Settings};

/// `catch (const std::exception& e)` (`core:src/wallet/wallet.cpp:517-521`). Core leaves the status unset.
fn unexpected(text: &str) -> DatabaseError {
    DatabaseError::load(format!("Unexpected exception: {text}"))
}

fn there(path: &Path) -> Result<bool, DatabaseError> {
    exists(path).map_err(|e| unexpected(&filesystem_error("status", &e, path)))
}

/// The backup of a restore: the path the client named, which Core's texts quote, and the file the launcher opened at it for
/// this process, or what it found there instead. Without the launcher's word the path is opened here.
#[derive(Debug)]
pub struct Backup<'a> {
    /// The client's path.
    pub path: &'a Path,
    /// What the launcher handed.
    pub handed: Option<Handed>,
}

impl<'a> From<&'a Path> for Backup<'a> {
    fn from(path: &'a Path) -> Self {
        Self { path, handed: None }
    }
}

impl<'a> From<&'a PathBuf> for Backup<'a> {
    fn from(path: &'a PathBuf) -> Self {
        Self::from(path.as_path())
    }
}

impl Backup<'_> {
    /// Core's `fs::exists` of the backup (`core:src/wallet/wallet.cpp:480`).
    fn there(&self) -> Result<bool, DatabaseError> {
        match &self.handed {
            None => there(self.path),
            Some(Handed::Status(error)) if is_not_found(error) => Ok(false),
            Some(Handed::Status(error)) => {
                Err(unexpected(&filesystem_error("status", error, self.path)))
            }
            Some(Handed::File(_) | Handed::Open(_)) => Ok(true),
        }
    }

    /// [`read_plain`] of the backup.
    fn read<T>(
        self,
        read: impl FnOnce(&mut File, &Metadata) -> io::Result<T>,
    ) -> Result<T, PlainError> {
        match self.handed {
            None => read_plain(self.path, read),
            Some(Handed::File(file)) => read_handed(file, read),
            Some(Handed::Status(error) | Handed::Open(error)) => Err(PlainError::Io(error)),
        }
    }
}

/// What Core looks at before it makes anything (`core:src/wallet/wallet.cpp:480-500`). The answer is whether the wallet's directory
/// is there.
pub fn check_restore<'a>(backup: impl Into<Backup<'a>>, dir: &Path) -> Result<bool, DatabaseError> {
    check_backup(&backup.into(), dir)
}

/// [`check_restore`] of a [`Backup`], which is kept for the copy.
pub fn check_backup(backup: &Backup<'_>, dir: &Path) -> Result<bool, DatabaseError> {
    if !backup.there()? {
        return Err(DatabaseError::core(
            DatabaseStatus::FailedInvalidBackupFile,
            "Backup file does not exist",
        ));
    }
    if !there(dir)? {
        return Ok(false);
    }
    let taken = |text: String| DatabaseError::core(DatabaseStatus::FailedAlreadyExists, text);
    if !fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err(taken(format!(
            "Failed to restore wallet. Database file exists '{}'.",
            path_text(dir)
        )));
    }
    let file = dir.join(DATA_FILE);
    if there(&file)? {
        return Err(taken(format!(
            "Failed to restore wallet. Database file exists in '{}'.",
            path_text(&file)
        )));
    }
    Ok(true)
}

/// What was made for a wallet that is restored. When it cannot be loaded, [`Restored::remove`] takes it away again.
#[derive(Debug)]
pub struct Restored {
    dir: PathBuf,
    /// The directory was made.
    made: bool,
    /// The file that was copied.
    file: Option<FileId>,
    /// The sidecar, once the restore had its turn. Without one nothing was made but the directory of the wallet.
    sidecar: Option<Sidecar>,
    /// Whether the sidecar's directory was there before. A confined wallet process is given it, made, and cannot remove it
    /// (`spec/06-security.md` §7); one the restore made goes with the rest.
    sidecar_was_there: bool,
    copies_dir: PathBuf,
    wallet_name: String,
    /// The copies (WF-170) that were there before.
    copies: Vec<PathBuf>,
}

/// Puts the backup in place as the wallet of the directory `dir` (`core:src/wallet/wallet.cpp:480-513`).
///
/// Other than Core's, the file is its owner's alone whatever the backup's mode is, a copy that is not whole is removed, and a
/// journal without a wallet is refused: SQLite would play it back on the file that was restored. While another program is at
/// the wallet, the restore is refused as an open is. It is refused too when the copies that are there of the wallet (WF-170)
/// cannot be listed.
pub fn restore_file<'a>(
    backup: impl Into<Backup<'a>>,
    dir: &Path,
    rails: &Rails,
    settings: &Settings,
) -> Result<Restored, DatabaseError> {
    let backup = backup.into();
    let made = !check_backup(&backup, dir)?;
    let journal = dir.join(JOURNAL_FILE);
    // A directory that is still to be made holds no journal; asked through a part of the way that is a file, the
    // journal would seem to be there, and Core's error is the one of making the directory.
    if !made && !missing(&journal) {
        return Err(rail(
            Rail::Journal,
            format!("{} is there without a wallet", path_text(&journal)),
        ));
    }
    if made {
        make_dir(dir)?;
    }
    let mut restored = Restored {
        dir: dir.to_path_buf(),
        made,
        file: None,
        sidecar: None,
        sidecar_was_there: false,
        copies_dir: rails.copies_dir.clone(),
        wallet_name: rails.wallet_name.clone(),
        copies: Vec::new(),
    };
    match restored.fill(backup, rails, settings) {
        Ok(()) => Ok(restored),
        Err(error) => {
            // Core's `fs::remove` throws here. What is said is why there is no wallet; the log says what had to stay.
            if let Err(e) = restored.remove() {
                settings.log.warning(format!(
                    "What a failed restore made in {} cannot be removed: {e}",
                    path_text(dir)
                ));
            }
            Err(error)
        }
    }
}

/// `TryCreateDirectories` (`core:src/util/fs_helpers.cpp:274-285`) of a directory that is not there.
fn make_dir(dir: &Path) -> Result<(), DatabaseError> {
    let make = |dir: &Path, recursive| {
        DirBuilder::new()
            .recursive(recursive)
            .mode(0o700)
            .create(dir)
    };
    let mut made = make(dir, false);
    if made
        .as_ref()
        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        && let Some(parent) = dir.parent()
    {
        made = make(parent, true).and_then(|()| make(dir, false));
    }
    match made {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(DatabaseError::core(
            DatabaseStatus::FailedAlreadyExists,
            format!("Failed to restore database path '{}'.", path_text(dir)),
        )),
        Err(e) => Err(unexpected(&filesystem_error(
            "cannot create directories",
            &e,
            dir,
        ))),
    }
}

impl Restored {
    fn fill(
        &mut self,
        backup: Backup<'_>,
        rails: &Rails,
        settings: &Settings,
    ) -> Result<(), DatabaseError> {
        // `remove` deletes every copy that is not in this list, so there is no restore without one.
        self.copies = copies(&self.copies_dir, &self.wallet_name).map_err(|e| {
            let dir = path_text(&self.copies_dir);
            let text = format!(
                "The copies of the wallet in {dir} cannot be listed: {}",
                os_text(&e)
            );
            rail(Rail::Copy, text)
        })?;
        let sidecar = Sidecar::new(&self.dir, &real_file(&self.dir)?, rails);
        self.sidecar_was_there = fs::symlink_metadata(&sidecar.home).is_ok();
        let file = self.dir.join(DATA_FILE);
        let path = backup.path;
        let copied = backup.read(|from, _| {
            // Until the copy is whole nobody else opens it, or makes a wallet in it (WF-172).
            let _turn = match sidecar.turn(Duration::ZERO) {
                Ok(Some(turn)) => turn,
                Ok(None) => {
                    // The other is at work in the directory, whoever made it.
                    self.made = false;
                    return Ok(Err(Database::cannot_lock(settings)));
                }
                Err(error) => return Ok(Err(error)),
            };
            self.sidecar = Some(sidecar);
            let mut out = create_private(&file)?;
            self.file = Some(FileId::of(&out.metadata()?));
            // A sidecar of a wallet that was here before says nothing of this one: its records are audited, whatever they
            // are. Until the file is made, it can be the one of a wallet that came to be here just now.
            if let Err(e) = self.forget() {
                let text = filesystem_error("remove", &e, &rails.state_dir);
                return Ok(Err(rail(Rail::Sidecar, text)));
            }
            let mut buffer = Zeroizing::new(vec![0; 1 << 16]);
            loop {
                let len = from.read(&mut buffer)?;
                if len == 0 {
                    break;
                }
                out.write_all(buffer.get(..len).unwrap_or_default())?;
            }
            out.sync_all()?;
            sync_dir(&self.dir)?;
            Ok(Ok(()))
        });
        // `fs::copy_file`, as libstdc++ has it. A source that is no regular file is `EINVAL` in the 32.1 release, as
        // `conformance/oracles/isolation.py` saw it restore from a directory (lab of 2026-12-07).
        let error = match copied {
            Ok(done) => return done,
            Err(PlainError::NotRegular) => Errno::INVAL.into(),
            Err(PlainError::OpenHere) => Errno::BUSY.into(),
            Err(PlainError::Io(error)) => error,
        };
        Err(unexpected(&filesystem_error_of_two(
            "cannot copy file",
            &error,
            (path, &file),
        )))
    }

    /// There is no sidecar of the path. Its directory stays, with the turn that is had on it.
    fn forget(&self) -> io::Result<()> {
        let Some(sidecar) = &self.sidecar else {
            return Ok(());
        };
        for file in [SIDECAR_FILE, SIDECAR_TEMPORARY] {
            gone(fs::remove_file(sidecar.home.join(file)))?;
        }
        Ok(())
    }

    /// The wallet could not be loaded, and no connection has it (`core:src/wallet/wallet.cpp:523-533`): what was made goes, and so do
    /// the sidecar and the copy that the load made. All of it is tried; the error is the first one.
    ///
    /// All of it stays when a connection has the wallet after all, or when another program is at it for longer than a close
    /// would wait (WF-172). The files stay when `wallet.dat` is another one. Both are errors.
    pub fn remove(self) -> io::Result<()> {
        // Without a sidecar there is nothing to remove but the directory, and that only when it is empty.
        let sidecar = self.sidecar.as_ref();
        let _turn = sidecar.map(Sidecar::turn_to_remove).transpose()?;
        let file = self.dir.join(DATA_FILE);
        let mut outcome = Ok(());
        let mut then = |done: io::Result<()>| {
            if outcome.is_ok() {
                outcome = done;
            }
        };
        match FileId::at(&file) {
            // No file was made.
            _ if self.file.is_none() => {}
            Ok(there) if there == self.file => {
                then(gone(fs::remove_file(&file)));
                then(gone(fs::remove_file(self.dir.join(JOURNAL_FILE))));
                then(self.forget());
                match copies(&self.copies_dir, &self.wallet_name) {
                    Ok(found) => {
                        for copy in found.iter().filter(|copy| !self.copies.contains(copy)) {
                            then(gone(fs::remove_file(copy)));
                        }
                    }
                    Err(error) => then(Err(error)),
                }
            }
            Ok(_) => then(Err(not_the_file())),
            Err(error) => then(Err(error)),
        }
        if self.made {
            then(gone(fs::remove_dir(&self.dir)));
        }
        if let Some(sidecar) = &self.sidecar
            && !self.sidecar_was_there
        {
            then(match fs::remove_dir(&sidecar.home) {
                // There is a sidecar of the wallet that stays.
                Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
                removed => gone(removed),
            });
        }
        outcome
    }
}

/// The file of a restore or an import is not at its path any more. Whatever is there now is not ours to remove, and ours can
/// be elsewhere.
pub(super) fn not_the_file() -> io::Error {
    io::Error::other("wallet.dat is not the file that was made")
}

/// What is not there need not be removed.
pub(super) fn gone(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}
