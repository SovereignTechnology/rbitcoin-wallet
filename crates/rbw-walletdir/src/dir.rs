//! The names of wallets and the wallet directory (`spec/05` section 1).
//!
//! Everything that looks into a file goes through the list of open files: a `wallet.dat` this process has loaded is known
//! to be a SQLite wallet and is not opened (WF-004, WF-177).

use std::fmt;
use std::fs::{self, FileType, ReadDir};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::error::{DatabaseError, DatabaseStatus};
use crate::files::{FileId, PlainError, open_files, read_plain};
use crate::log::Log;
use crate::network::MessageStart;
use crate::path::{
    abs_path_join, elements, has_bak_extension, lexically_normal, os_text, path_bytes, path_of,
    path_text, quoted,
};

/// The name of the data file in a wallet's directory (`core:src/wallet/db.cpp:89-92`).
pub const DATA_FILE: &str = "wallet.dat";
/// The 16 bytes a SQLite file begins with.
pub const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// `VerifyWallets`' check of `-walletdir` (`core:src/wallet/load.cpp:31-50`): the canonical path, or the text of the error.
pub fn verify_wallet_dir(wallet_dir: &Path) -> Result<PathBuf, String> {
    let text = path_text(wallet_dir);
    let canonical = match fs::canonicalize(wallet_dir) {
        Ok(path) if fs::metadata(&path).is_ok() => path,
        _ => return Err(format!("Specified -walletdir \"{text}\" does not exist")),
    };
    if !is_directory(&canonical) {
        Err(format!(
            "Specified -walletdir \"{text}\" is not a directory"
        ))
    } else if !wallet_dir.is_absolute() {
        Err(format!(
            "Specified -walletdir \"{text}\" is a relative path"
        ))
    } else {
        Ok(canonical)
    }
}

/// `GetWalletDir` (`core:src/wallet/walletutil.cpp:13-30`): `-walletdir`, or the empty path when that is no directory; else
/// `wallets` in the chain's data directory when it is there, else that directory. Nothing is made.
pub fn get_wallet_dir(wallet_dir: Option<&Path>, net_datadir: &Path) -> PathBuf {
    match wallet_dir {
        Some(path) if is_directory(path) => path.to_path_buf(),
        Some(_) => PathBuf::new(),
        None => {
            let wallets = net_datadir.join("wallets");
            if is_directory(&wallets) {
                wallets
            } else {
                net_datadir.to_path_buf()
            }
        }
    }
}

fn is_directory(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_dir())
}

/// `symlink_status` without an error for a path that is not there: `None`.
fn symlink_status(path: &Path) -> io::Result<Option<FileType>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata.file_type())),
        Err(error) if is_not_found(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// `file_type::not_found`: no such file, or a part of the path that is not a directory.
pub fn is_not_found(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// `exists` of a path, symbolic links followed. The errors are the ones `std::filesystem` throws.
pub fn exists(path: &Path) -> io::Result<bool> {
    match fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if is_not_found(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

fn bad_path(text: impl Into<String>) -> DatabaseError {
    DatabaseError::core(DatabaseStatus::FailedBadPath, text)
}

/// `std::filesystem::filesystem_error`'s text.
pub fn filesystem_error(what: &str, error: &io::Error, path: &Path) -> String {
    format!(
        "filesystem error: {what}: {} [{}]",
        os_text(error),
        path_text(path)
    )
}

/// [`filesystem_error`] with two paths.
pub fn filesystem_error_of_two(what: &str, error: &io::Error, paths: (&Path, &Path)) -> String {
    format!(
        "{} [{}]",
        filesystem_error(what, error, paths.0),
        path_text(paths.1)
    )
}

/// `GetWalletPath` (`core:src/wallet/wallet.cpp:2957-2994`): the directory of the wallet with this name, or Core's text.
pub fn get_wallet_path(wallet_dir: &Path, name: &str) -> Result<PathBuf, DatabaseError> {
    let normal = lexically_normal(name.as_bytes());
    let (root, names) = elements(name.as_bytes());
    if elements(&normal) != (root, names.clone()) {
        return Err(bad_path("Wallet name given as a path must be normalized"));
    }
    if !root && matches!(names.first(), Some(&b"." | &b"..")) {
        return Err(bad_path(
            "Wallet name given as a relative path cannot begin with ./ or ../, for wallets not in the walletdir, please use an absolute path.",
        ));
    }
    if root && names.is_empty() {
        return Err(bad_path("Wallet name cannot be the root path"));
    }
    let path = abs_path_join(wallet_dir, &path_of(name.as_bytes()));
    let file_type = symlink_status(&path)
        .map_err(|e| bad_path(filesystem_error("symlink_status", &e, &path)))?;
    let good = match file_type {
        None => true,
        Some(t) if t.is_dir() => true,
        Some(t) if t.is_symlink() => is_directory(&path),
        // The name of a BDB file in the wallet directory.
        Some(t) if t.is_file() => !root && matches!(names.as_slice(), [one] if !one.is_empty()),
        Some(_) => false,
    };
    if good {
        return Ok(path);
    }
    Err(bad_path(format!(
        "Invalid -wallet path '{name}'. -wallet path should point to a directory where wallet.dat and database/log.?????????? files can be stored, a location where such a directory could be created, or (for backwards compatibility) the name of an existing data file in -walletdir ({})",
        quoted(&path_text(wallet_dir))
    )))
}

/// A database format, with Core's name for it as `Display`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `sqlite`.
    Sqlite,
    /// `bdb`, a legacy wallet.
    Bdb,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sqlite => "sqlite",
            Self::Bdb => "bdb",
        })
    }
}

/// What the two format checks see of a file.
enum Seen<T> {
    /// There is none, it is too small, or it cannot be read.
    Nothing,
    /// A connection of ours has it.
    Loaded,
    Data(T),
}

/// The part `IsBDBFile` and `IsSQLiteFile` share. What is not a regular file is not opened: Core's open of a pipe would
/// wait.
fn look<T>(
    path: &Path,
    least: u64,
    log: &Log,
    read: impl FnOnce(&mut fs::File) -> io::Result<T>,
) -> io::Result<Seen<T>> {
    if !exists(path)? {
        return Ok(Seen::Nothing);
    }
    // As Core, which asks for the size first and does not open what is too small. The launcher lists the wallet directory,
    // and that can be the data directory: a descriptor of ours on its `.lock`, which is empty, would drop the launcher's
    // own lock when it is closed (`spec/07` LA-101).
    let small = fs::metadata(path).is_ok_and(|metadata| {
        metadata.is_file()
            && metadata.len() < least
            && !open_files().contains(FileId::of(&metadata))
    });
    if small {
        return Ok(Seen::Nothing);
    }
    let found = read_plain(path, |file, metadata| {
        if metadata.len() < least {
            return Ok(None);
        }
        read(file).map(Some)
    });
    match found {
        Ok(Some(data)) => Ok(Seen::Data(data)),
        Ok(None) | Err(PlainError::Io(_)) => Ok(Seen::Nothing),
        Err(PlainError::OpenHere) => Ok(Seen::Loaded),
        Err(PlainError::NotRegular) => {
            let error = if is_directory(path) {
                rustix::io::Errno::ISDIR
            } else {
                rustix::io::Errno::OPNOTSUPP
            };
            log.warning(format!(
                "Error reading file_size: {} [{}]",
                os_text(&error.into()),
                path_text(path)
            ));
            Ok(Seen::Nothing)
        }
    }
}

/// `IsBDBFile` (`core:src/wallet/db.cpp:94-117`). The error is one Core throws.
pub fn is_bdb_file(path: &Path, log: &Log) -> io::Result<bool> {
    let seen = look(path, 4096, log, |file| {
        let mut magic = [0; 4];
        file.seek(SeekFrom::Start(12))?;
        file.read_exact(&mut magic)?;
        Ok(u32::from_le_bytes(magic))
    })?;
    Ok(matches!(seen, Seen::Data(0x0005_3162 | 0x6231_0500)))
}

/// `IsSQLiteFile` (`core:src/wallet/db.cpp:119-151`). A file that a connection of ours has is one.
pub fn is_sqlite_file(path: &Path, network: MessageStart, log: &Log) -> io::Result<bool> {
    let seen = look(path, 512, log, |file| {
        let mut header = [0; 72];
        file.read_exact(&mut header)?;
        Ok(header)
    })?;
    Ok(match seen {
        Seen::Nothing => false,
        Seen::Loaded => true,
        Seen::Data(header) => header.starts_with(SQLITE_MAGIC) && header.ends_with(&network.0),
    })
}

/// `BDBDataFile` (`core:src/wallet/db.cpp:75-87`).
fn bdb_data_file(path: &Path) -> PathBuf {
    if fs::metadata(path).is_ok_and(|m| m.is_file()) {
        path.to_path_buf()
    } else {
        path.join(DATA_FILE)
    }
}

/// `ListDatabases` (`core:src/wallet/db.cpp:23-73`): the wallets in a wallet directory, by their paths in it, in the order the
/// directories give them. Symbolic links to directories are looked at and not walked into.
///
/// Core's two log lines have the path that was not read.
pub fn list_databases(
    wallet_dir: &Path,
    network: MessageStart,
    log: &Log,
) -> Vec<(PathBuf, Format)> {
    let mut found = Vec::new();
    let mut open: Vec<ReadDir> = Vec::new();
    let end = |error: &io::Error| {
        log.warning(format!(
            "Error scanning directory entries under {}: {}",
            path_text(wallet_dir),
            os_text(error)
        ));
    };
    match fs::read_dir(wallet_dir) {
        Ok(entries) => open.push(entries),
        Err(error) => {
            end(&error);
            return found;
        }
    }
    while let Some(entries) = open.last_mut() {
        let entry = match entries.next() {
            None => {
                open.pop();
                continue;
            }
            Some(Ok(entry)) => entry,
            Some(Err(error)) => {
                end(&error);
                return found;
            }
        };
        let path = entry.path();
        let top = open.len() == 1;
        match look_at_entry(&path, wallet_dir, top, network, log) {
            Ok(wallet) => found.extend(wallet),
            Err((error, at)) => {
                log.warning(format!(
                    "Error while scanning wallet dir item: {} [{}].",
                    filesystem_error("status", &error, &at),
                    path_text(&path)
                ));
                continue;
            }
        }
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            // A directory that can be entered and not listed ends Core's walk.
            match fs::read_dir(&path) {
                Ok(entries) => open.push(entries),
                Err(error) => {
                    end(&error);
                    return found;
                }
            }
        }
    }
    found
}

/// One entry of the walk. The error has the path that was asked for.
fn look_at_entry(
    path: &Path,
    wallet_dir: &Path,
    top: bool,
    network: MessageStart,
    log: &Log,
) -> Result<Option<(PathBuf, Format)>, (io::Error, PathBuf)> {
    let relative = path.strip_prefix(wallet_dir).unwrap_or(path).to_path_buf();
    let bdb = |file: &Path| is_bdb_file(file, log).map_err(|e| (e, file.to_path_buf()));
    let sqlite =
        |file: &Path| is_sqlite_file(file, network, log).map_err(|e| (e, file.to_path_buf()));
    let status = match fs::metadata(path) {
        Ok(metadata) => Some(metadata.file_type()),
        Err(error) if is_not_found(&error) => None,
        Err(error) => return Err((error, path.to_path_buf())),
    };
    if status.is_some_and(|t| t.is_dir()) {
        if bdb(&path.join(DATA_FILE))? {
            return Ok(Some((relative, Format::Bdb)));
        }
        if sqlite(&path.join(DATA_FILE))? {
            return Ok(Some((relative, Format::Sqlite)));
        }
        return Ok(None);
    }
    let name = path.file_name().unwrap_or_default();
    let regular = symlink_status(path)
        .map_err(|e| (e, path.to_path_buf()))?
        .is_some_and(|t| t.is_file());
    if !top || !regular || has_bak_extension(name) {
        return Ok(None);
    }
    if name.as_bytes() == DATA_FILE.as_bytes() {
        if bdb(path)? {
            return Ok(Some((PathBuf::new(), Format::Bdb)));
        }
        if sqlite(path)? {
            return Ok(Some((PathBuf::new(), Format::Sqlite)));
        }
        return Ok(None);
    }
    Ok(bdb(path)?.then_some((relative, Format::Bdb)))
}

/// `DatabaseOptions` (`core:src/wallet/db.h:168-178`), as far as it is about the file. `require_format` is not there: the one
/// format that is opened is SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatabaseOptions {
    /// The wallet must be there.
    pub require_existing: bool,
    /// It must not be there.
    pub require_create: bool,
    /// The application id, the schema version and the integrity are checked after the open. What a file holds is checked
    /// always (WF-173).
    pub verify: bool,
}

impl Default for DatabaseOptions {
    fn default() -> Self {
        Self {
            require_existing: false,
            require_create: false,
            verify: true,
        }
    }
}

/// The part of `MakeDatabase` (`core:src/wallet/walletdb.cpp:1329-1383`) before anything is opened. `true` when there is a wallet.
/// After [`get_wallet_path`] this is all of `MakeWalletDatabase` (`core:src/wallet/wallet.cpp:2996-3004`) that needs no SQLite.
pub fn examine(
    path: &Path,
    options: &DatabaseOptions,
    network: MessageStart,
    log: &Log,
) -> Result<bool, DatabaseError> {
    let shown = path_text(path);
    let there = symlink_status(path).map_err(|e| {
        bad_path(format!(
            "Failed to access database path '{shown}': {}",
            os_text(&e)
        ))
    })?;
    let bad_format = |text: String| DatabaseError::core(DatabaseStatus::FailedBadFormat, text);
    // Core lets these two exceptions out of `MakeDatabase`.
    let thrown = |file: &Path, e: &io::Error| bad_path(filesystem_error("status", e, file));
    let mut format = None;
    if there.is_some() {
        let file = bdb_data_file(path);
        if is_bdb_file(&file, log).map_err(|e| thrown(&file, &e))? {
            format = Some(Format::Bdb);
        }
        let file = path.join(DATA_FILE);
        if is_sqlite_file(&file, network, log).map_err(|e| thrown(&file, &e))? {
            if format.is_some() {
                return Err(bad_format(format!(
                    "Failed to load database path '{shown}'. Data is in ambiguous format."
                )));
            }
            format = Some(Format::Sqlite);
        }
    } else if options.require_existing {
        return Err(DatabaseError::core(
            DatabaseStatus::FailedNotFound,
            format!("Failed to load database path '{shown}'. Path does not exist."),
        ));
    }
    if format.is_none() && options.require_existing {
        return Err(bad_format(format!(
            "Failed to load database path '{shown}'. Data is not in recognized format."
        )));
    }
    if format.is_some() && options.require_create {
        return Err(DatabaseError::core(
            DatabaseStatus::FailedAlreadyExists,
            format!("Failed to create database path '{shown}'. Database already exists."),
        ));
    }
    if format == Some(Format::Bdb) {
        return Err(DatabaseError::core(
            DatabaseStatus::FailedLegacyDisabled,
            format!(
                "Failed to open database path '{shown}'. The wallet appears to be a Legacy wallet, please use the wallet migration tool (migratewallet RPC or the GUI option)."
            ),
        ));
    }
    Ok(format.is_some())
}

/// Whether two paths are the same for `std::filesystem`: for the duplicates among `-wallet` settings
/// (`core:src/wallet/load.cpp:78-92`).
pub fn is_same_path(a: &Path, b: &Path) -> bool {
    elements(path_bytes(a)) == elements(path_bytes(b))
}

#[cfg(test)]
mod tests;
