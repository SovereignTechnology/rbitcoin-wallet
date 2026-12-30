//! The container: one SQLite connection on one `wallet.dat`, opened, locked and checked in Core's order
//! (`core:src/wallet/sqlite.cpp`, `spec/05` section 2).
//!
//! [`Database`] is `SQLiteDatabase` and [`Batch`] is `SQLiteBatch`. What is different from Core, and why:
//!
//! * The flags are `READWRITE | FULLMUTEX | NOFOLLOW` (WF-021). There is no `CREATE`: a new file is made first, by us,
//!   for its owner alone and only where none is. The directory part of the path is made canonical, since `NOFOLLOW`
//!   refuses a symbolic link anywhere in a path and Core lets a wallet's directory be one; the last part may not be one.
//! * The settings of WF-029 are made right after the open.
//! * `synchronous` is never turned off (WF-025): `-unsafesqlitesync` has no effect here.
//! * Core's `SQLITE_CONFIG_LOG` callback cannot be set without `unsafe`, so SQLite's own error log goes nowhere. The
//!   result codes are logged as Core logs them.
//! * Statements are prepared for each call and not kept by the batch.
//! * Where a second writer waits for the first in Core, it gets [`BatchError::Busy`]: one thread would wait for itself.
//!   A caller that shares a wallet among threads holds the [`Database`] under its own lock.
//! * Where Core asserts, the caller gets an error.
//!
//! Memory: a value is copied into a [`SecretBytes`], which is wiped. The copies SQLite makes (the bound parameter and
//! the page cache) are freed without being wiped, as in Core.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use rbw_keys::SecretBytes;
use rusqlite::backup::{Backup, StepResult};
use rusqlite::config::DbConfig;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, Statement};
use rustix::fs::{FallocateFlags, Mode, OFlags, StatVfs};
use rustix::io::Errno;

use crate::dir::DATA_FILE;
use crate::error::{DatabaseError, DatabaseStatus, Rail};
use crate::files::{FileId, HandedFile, OpenFiles, Registration, is_locked_file, open_files};
use crate::log::Log;
use crate::network::MessageStart;
use crate::path::{os_text, path_text};

/// `WALLET_SCHEMA_VERSION` (`core:src/wallet/sqlite.cpp:27`).
pub const WALLET_SCHEMA_VERSION: i32 = 0;
/// The one table, as Core creates it (`core:src/wallet/sqlite.cpp:333`).
pub const CREATE_TABLE: &str =
    "CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)";
/// The name of the rollback journal beside it (`core:src/wallet/sqlite.h:159-165`).
pub const JOURNAL_FILE: &str = "wallet.dat-journal";

const READ: &str = "SELECT value FROM main WHERE key = ?";
const INSERT: &str = "INSERT INTO main VALUES(?, ?)";
const OVERWRITE: &str = "INSERT or REPLACE into main values(?, ?)";
const DELETE: &str = "DELETE FROM main WHERE key = ?";
const DELETE_PREFIX: &str = "DELETE FROM main WHERE instr(key, ?) = 1";
const CURSOR: &str = "SELECT key, value FROM main";
/// Ours: the dump's lines in their order, for the sidecar's hash.
const CURSOR_SORTED: &str = "SELECT key, value FROM main ORDER BY key";
const CURSOR_FROM: &str = "SELECT key, value FROM main WHERE key >= ?";
const CURSOR_RANGE: &str = "SELECT key, value FROM main WHERE key >= ? AND key < ?";

/// What a [`Database`] is opened with.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The chain the wallet belongs to.
    pub network: MessageStart,
    /// Core's `CLIENT_NAME`, which is in the text of a wallet that is locked.
    pub client_name: String,
    /// Where log lines go.
    pub log: Log,
}

/// `sqlite3_errstr` of a result code.
fn errstr(code: i32) -> &'static str {
    rusqlite::ffi::code_to_str(code)
}

/// The schema or the records cannot be read.
fn unread(code: i32) -> DatabaseError {
    DatabaseError::rail(
        Rail::Hostile,
        format!("The wallet file's schema cannot be read: {}", errstr(code)),
    )
}

/// The result code in an error of `rusqlite`. Its message is never used: SQLite's own can quote the file.
fn code(error: &rusqlite::Error) -> i32 {
    error
        .sqlite_error()
        .map_or(rusqlite::ffi::SQLITE_ERROR, |e| e.extended_code.get())
}

#[cfg(test)]
thread_local! {
    /// Every statement this thread prepared, for the comparison with Core's sequence.
    pub(crate) static STATEMENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// What runs once SQLite has closed a file of this thread, before the file is off the list.
    pub(crate) static AFTER_CLOSE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

fn prepare<'a>(conn: &'a Connection, sql: &str) -> Result<Statement<'a>, i32> {
    #[cfg(test)]
    STATEMENTS.with(|list| list.borrow_mut().push(sql.to_owned()));
    conn.prepare(sql).map_err(|e| code(&e))
}

/// `sqlite3_exec`: one statement, whose rows are not read.
fn exec(conn: &Connection, sql: &str) -> Result<(), i32> {
    #[cfg(test)]
    STATEMENTS.with(|list| list.borrow_mut().push(sql.to_owned()));
    conn.execute_batch(sql).map_err(|e| code(&e))
}

/// `SetPragma` (`core:src/wallet/sqlite.cpp:96-103`).
fn set_pragma(conn: &Connection, name: &str, value: &str, text: &str) -> Result<(), DatabaseError> {
    exec(conn, &format!("PRAGMA {name} = {value}"))
        .map_err(|c| DatabaseError::load(format!("SQLiteDatabase: {text}: {}\n", errstr(c))))
}

/// Compile options the bundled SQLite must have (WF-028): Core's, but for the ones `rusqlite` cannot be linked
/// without (`OMIT_AUTOINIT`) or that only differ in what is counted (`DEFAULT_MEMSTATUS=0` is not listed when off).
const REQUIRED: [&str; 9] = [
    "DQS=0",
    "LIKE_DOESNT_MATCH_BLOBS",
    "OMIT_DECLTYPE",
    "OMIT_DEPRECATED",
    "OMIT_JSON",
    "OMIT_LOAD_EXTENSION",
    "OMIT_PROGRESS_CALLBACK",
    "OMIT_SHARED_CACHE",
    "THREADSAFE=1",
];
/// Beginnings of options it must not have: what reads more than plain tables, and what changes durability.
const REFUSED: [&str; 10] = [
    "ENABLE_DBSTAT_VTAB",
    "ENABLE_FTS",
    "ENABLE_GEOPOLY",
    "ENABLE_LOAD_EXTENSION",
    "ENABLE_RTREE",
    "ENABLE_SQLLOG",
    "EXTRA_DURABLE",
    "NO_SYNC",
    "OMIT_JOURNAL",
    "USE_URI",
];

fn check_options(options: &[String], version: &str) -> Result<(), String> {
    if version != rusqlite::ffi::SQLITE_VERSION.to_string_lossy() {
        return Err("the SQLite that is linked is not the bundled one".to_owned());
    }
    for name in REQUIRED {
        if !options.iter().any(|option| option == name) {
            return Err(format!("SQLite was built without {name}"));
        }
    }
    for name in REFUSED {
        if options.iter().any(|option| option.starts_with(name)) {
            return Err(format!("SQLite was built with {name}"));
        }
    }
    Ok(())
}

/// Whether the SQLite in this program was built with the options of WF-028, from `PRAGMA compile_options`. Every open
/// asks, and nothing is opened when it was not. The answer is found once, on a connection without a file.
pub fn check_build() -> Result<(), DatabaseError> {
    static ANSWER: OnceLock<Result<(), String>> = OnceLock::new();
    ANSWER
        .get_or_init(|| {
            let ask = || -> rusqlite::Result<Vec<String>> {
                let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_FULL_MUTEX;
                let conn = Connection::open_in_memory_with_flags(flags)?;
                let mut statement = conn.prepare("PRAGMA compile_options")?;
                statement.query_map([], |row| row.get(0))?.collect()
            };
            let options = ask().map_err(|e| {
                format!(
                    "SQLite's compile options cannot be read: {}",
                    errstr(code(&e))
                )
            })?;
            check_options(&options, rusqlite::version())
        })
        .clone()
        .map_err(|why| {
            DatabaseError::rail(
                Rail::Build,
                format!(
                    "{why}. Wallet files are not opened by such a build: set LIBSQLITE3_FLAGS as in tools/sqlite-flags.sh and build again."
                ),
            )
        })
}

/// Where a wallet's file is.
#[derive(Debug, Clone)]
pub(crate) struct Place {
    /// Its directory, as Core names it.
    pub(crate) dir: PathBuf,
    /// The file, as Core names it: the directory and `wallet.dat`.
    pub(crate) file: PathBuf,
}

impl Place {
    /// `SQLiteDataFile` (`core:src/wallet/db.cpp:89-92`).
    pub(crate) fn in_dir(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            file: dir.join(DATA_FILE),
        }
    }

    /// The file's path without a symbolic link in its directory part.
    pub(crate) fn real(&self) -> io::Result<PathBuf> {
        Ok(fs::canonicalize(&self.dir)?.join(DATA_FILE))
    }

    pub(crate) fn journal(&self) -> PathBuf {
        self.dir.join(JOURNAL_FILE)
    }
}

#[derive(Debug, Clone)]
enum Kind {
    /// A wallet.
    File(Place),
    /// No file.
    Memory,
    /// A file that is only read, with the path of the wallet it is a copy of for the texts.
    Copy { path: PathBuf, shown: PathBuf },
}

/// What an open does about the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenMode {
    /// The file is there and has its table.
    Existing,
    /// The file is made when it is not there, and the table when it is not.
    Create,
}

/// A connection and its place on the list of open files. It ends with [`Handle::close`]: dropped, the connection would
/// close before the file left the list, and not in one hold of it.
struct Handle {
    conn: Connection,
    registration: Option<Registration>,
}

impl Handle {
    /// `sqlite3_close`, and the file off the list in the same hold of the list. A file that was removed while it was
    /// open is gone once SQLite closes it, and the filesystem can give its device and inode to the next new file at
    /// once: in between, another thread would find that new file on the list and refuse it as one that is open. SQLite
    /// ends its own record of the file and closes it under one lock in the same way (`unixClose`,
    /// crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:44267-44287).
    ///
    /// When the close fails the connection is still open: SQLite refuses before it has closed anything
    /// (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:193929-193933). It is left so, and the file stays on the list,
    /// as it is while a descriptor of it is open.
    fn close(self) -> Result<(), i32> {
        let Self { conn, registration } = self;
        let mut list = registration.as_ref().map(|_| open_files());
        match conn.close() {
            Ok(()) => {
                #[cfg(test)]
                if let Some(hook) = AFTER_CLOSE.with(|hook| hook.borrow_mut().take()) {
                    hook();
                }
                if let (Some(list), Some(registration)) = (list.as_mut(), registration) {
                    list.unregister(registration);
                }
                Ok(())
            }
            Err((conn, error)) => {
                std::mem::forget(conn);
                std::mem::forget(registration);
                Err(code(&error))
            }
        }
    }
}

/// `SQLiteDatabase`.
pub struct Database {
    handle: RefCell<Option<Handle>>,
    kind: Kind,
    settings: Settings,
    /// Core's write semaphore: a batch has a transaction.
    writing: Cell<bool>,
    /// The batch statements were prepared on this connection once.
    statements_checked: Cell<bool>,
    /// A statement that is to fail (Core's `DbExecBlocker`, `core:src/wallet/test/db_tests.cpp:232`).
    #[cfg(test)]
    pub(crate) blocked: RefCell<Option<&'static str>>,
}

impl fmt::Debug for Database {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Database")
    }
}

/// `TryCreateDirectories` (`core:src/util/fs_helpers.cpp:274-285`). Directories it makes are their owner's alone.
pub(crate) fn try_create_directories(dir: &Path) -> Result<(), DatabaseError> {
    match DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(_) if fs::metadata(dir).is_ok_and(|m| m.is_dir()) => Ok(()),
        Err(error) => Err(DatabaseError::load(format!(
            "filesystem error: cannot create directories: {} [{}]",
            os_text(&error),
            path_text(dir)
        ))),
    }
}

/// Whether `length` bytes fit on the disk once a file gives back its `blocks`, which are of 512 bytes. A filesystem that
/// does not say how large it is does not say what is free either.
fn has_room(disk: &StatVfs, blocks: u64, length: u64) -> bool {
    let free = disk.f_bavail.saturating_mul(disk.f_frsize);
    disk.f_blocks == 0 || length <= free.saturating_add(blocks.saturating_mul(512))
}

/// Finds out whether the disk has room for `length` bytes of `file`, whose contents and length stay as they are. A filesystem
/// without `fallocate` (exFAT, NFS 3) is asked what is free. One that cannot tell says nothing: then the write finds out.
fn check_room(file: &File, length: u64) -> io::Result<()> {
    let taken = loop {
        match rustix::fs::fallocate(file, FallocateFlags::KEEP_SIZE, 0, length) {
            Err(Errno::INTR) => {}
            taken => break taken,
        }
    };
    match taken {
        Ok(()) => Ok(()),
        Err(Errno::OPNOTSUPP | Errno::NOSYS) => {
            let blocks = file.metadata()?.blocks();
            match rustix::fs::fstatvfs(file) {
                Ok(disk) if !has_room(&disk, blocks, length) => Err(Errno::NOSPC.into()),
                _ => Ok(()),
            }
        }
        Err(error) => {
            // What there was of it is given back.
            let _ = file.metadata().and_then(|m| file.set_len(m.len()));
            Err(error.into())
        }
    }
}

/// What `file` holds becomes the bytes of the file at `from`, written through. When there is no room for them it stays what it
/// was: the backup from before is not lost to a full disk.
///
/// It is still lost when the write does not come to its end. The old bytes are given up first, and after that another program
/// can take the room, the disk can fail and this process can be killed.
fn replace_with(file: &mut File, from: &Path) -> io::Result<()> {
    let mut from = File::open(from)?;
    check_room(file, from.metadata()?.len())?;
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    // Keys pass through it when the wallet is not encrypted.
    let mut buffer = zeroize::Zeroizing::new(vec![0; 1 << 16]);
    loop {
        let len = from.read(&mut buffer)?;
        if len == 0 {
            break;
        }
        file.write_all(buffer.get(..len).unwrap_or_default())?;
    }
    file.sync_all()
}

/// `IsDirWritable` (`core:src/util/fs_helpers.cpp:326-347`).
fn is_dir_writable(dir: &Path) -> Result<bool, DatabaseError> {
    if !fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err(DatabaseError::load(format!(
            "Path {} is not a directory",
            path_text(dir)
        )));
    }
    let mut random = [0_u8; 8];
    rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
        .map_err(|e| DatabaseError::load(format!("getrandom: {}", os_text(&e.into()))))?;
    let path = dir.join(format!(".tmp_{}", u64::from_le_bytes(random)));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    match rustix::fs::open(&path, flags, Mode::RUSR | Mode::WUSR) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&path);
            Ok(true)
        }
        Err(_) => Ok(false),
    }
}

impl Database {
    /// A database without a file (`core:src/wallet/sqlite.cpp:725-732`): for tests, and for what `exportwatchonlywallet` makes and
    /// copies.
    pub fn in_memory(settings: Settings) -> Result<Self, DatabaseError> {
        Self::new(Kind::Memory, settings, OpenMode::Create)
    }

    /// Core's `Open` (`core:src/wallet/sqlite.cpp:256-347`) on `<dir>/wallet.dat`. The rails of `spec/05` section 10 come before
    /// this: [`crate::rails`] is how the rest of the program opens a wallet.
    pub(crate) fn open(
        dir: &Path,
        settings: Settings,
        mode: OpenMode,
    ) -> Result<Self, DatabaseError> {
        Self::new(Kind::File(Place::in_dir(dir)), settings, mode)
    }

    /// A copy of the wallet `shown`, for reading: no lock, no journal, and no way to write.
    pub(crate) fn open_copy(
        path: &Path,
        shown: &Path,
        settings: Settings,
    ) -> Result<Self, DatabaseError> {
        let kind = Kind::Copy {
            path: path.to_path_buf(),
            shown: shown.to_path_buf(),
        };
        Self::new(kind, settings, OpenMode::Existing)
    }

    fn new(kind: Kind, settings: Settings, mode: OpenMode) -> Result<Self, DatabaseError> {
        let handle = Self::connect(&kind, &settings, mode)?;
        Ok(Self {
            handle: RefCell::new(Some(handle)),
            kind,
            settings,
            writing: Cell::new(false),
            statements_checked: Cell::new(false),
            #[cfg(test)]
            blocked: RefCell::new(None),
        })
    }

    fn lock_text(settings: &Settings) -> String {
        format!(
            "SQLiteDatabase: Unable to obtain an exclusive lock on the database, is it being used by another instance of {}?\n",
            settings.client_name
        )
    }

    /// The refusal of a file that another connection of this process has open, with the text Core gives for a lock.
    pub(crate) fn open_here(settings: &Settings) -> DatabaseError {
        DatabaseError {
            status: DatabaseStatus::FailedLoad,
            text: Self::lock_text(settings),
            rail: Some(Rail::OpenHere),
        }
    }

    /// What Core says about a file that another process has locked, and about one SQLite will not read: its first read is the
    /// lock.
    pub(crate) fn cannot_lock(settings: &Settings) -> DatabaseError {
        DatabaseError::load(Self::lock_text(settings))
    }

    fn connect(kind: &Kind, settings: &Settings, mode: OpenMode) -> Result<Handle, DatabaseError> {
        check_build()?;
        let cannot_open = |c: i32| {
            DatabaseError::load(format!(
                "SQLiteDatabase: Failed to open database: {}\n",
                errstr(c)
            ))
        };
        let handle = match kind {
            Kind::Memory => {
                let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_FULL_MUTEX;
                let conn = Connection::open_in_memory_with_flags(flags)
                    .map_err(|e| cannot_open(code(&e)))?;
                Handle {
                    conn,
                    registration: None,
                }
            }
            Kind::Copy { path, .. } => {
                let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_FULL_MUTEX
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW;
                let real = fs::canonicalize(path).map_err(|e| {
                    DatabaseError::load(format!(
                        "SQLiteDatabase: Failed to open database: {}\n",
                        os_text(&e)
                    ))
                })?;
                Self::open_registered(&real, flags, settings, &cannot_open)?
            }
            Kind::File(place) => {
                if mode == OpenMode::Create {
                    try_create_directories(&place.dir)?;
                }
                if !is_dir_writable(&place.dir)? {
                    return Err(DatabaseError::load(format!(
                        "SQLiteDatabase: Failed to open database in directory '{}': directory is not writable",
                        path_text(&place.dir)
                    )));
                }
                let real = place.real().map_err(|e| {
                    DatabaseError::load(format!(
                        "SQLiteDatabase: Failed to open database: {}\n",
                        os_text(&e)
                    ))
                })?;
                if mode == OpenMode::Create {
                    // SQLite makes a file with the permissions the umask leaves, and follows a path that came to be
                    // after we looked. This does neither. An existing file is opened, as in Core.
                    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
                    let list = open_files();
                    match rustix::fs::open(&real, flags, Mode::RUSR | Mode::WUSR) {
                        Ok(file) => drop(file),
                        Err(rustix::io::Errno::EXIST) => {}
                        Err(_) => return Err(cannot_open(rusqlite::ffi::SQLITE_CANTOPEN)),
                    }
                    drop(list);
                }
                let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_FULL_MUTEX
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW;
                Self::open_registered(&real, flags, settings, &cannot_open)?
            }
        };
        if let Err(error) = Self::configure(&handle.conn, kind, settings, mode) {
            let _ = handle.close();
            return Err(error);
        }
        Ok(handle)
    }

    /// `sqlite3_open_v2` and the list of open files, so that no file is opened twice and no file on the list is
    /// opened by `std` in between.
    fn open_registered(
        real: &Path,
        flags: OpenFlags,
        settings: &Settings,
        cannot_open: &dyn Fn(i32) -> DatabaseError,
    ) -> Result<Handle, DatabaseError> {
        let mut list = open_files();
        let metadata =
            fs::symlink_metadata(real).map_err(|_| cannot_open(rusqlite::ffi::SQLITE_CANTOPEN))?;
        if metadata.is_symlink() {
            return Err(DatabaseError::rail(
                Rail::NotAFile,
                format!(
                    "{} is a symbolic link. A wallet file is only opened by its own name: the journal beside another name would be another file.",
                    path_text(real)
                ),
            ));
        }
        if !metadata.is_file() {
            return Err(cannot_open(rusqlite::ffi::SQLITE_CANTOPEN));
        }
        if list.contains(FileId::of(&metadata)) {
            return Err(Self::open_here(settings));
        }
        let conn = Connection::open_with_flags(real, flags).map_err(|e| cannot_open(code(&e)))?;
        let after = FileId::at(real)
            .ok()
            .flatten()
            .ok_or_else(|| cannot_open(rusqlite::ffi::SQLITE_CANTOPEN))?;
        // Nothing after this may fail while the list is held: the registration's end asks for it.
        let registration = list.register(after);
        drop(list);
        match registration {
            Some(registration) => Ok(Handle {
                conn,
                registration: Some(registration),
            }),
            None => Err(Self::open_here(settings)),
        }
    }

    /// Everything after `sqlite3_open_v2`, in Core's order.
    fn configure(
        conn: &Connection,
        kind: &Kind,
        settings: &Settings,
        mode: OpenMode,
    ) -> Result<(), DatabaseError> {
        // Ours, before any statement: WF-022 and WF-029. Extension loading is not in this SQLite at all.
        conn.busy_timeout(Duration::ZERO).map_err(|e| {
            DatabaseError::rail(
                Rail::Build,
                format!("SQLite cannot be configured: {}", errstr(code(&e))),
            )
        })?;
        for (option, value) in [
            (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
            (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        ] {
            if !matches!(conn.set_db_config(option, value), Ok(now) if now == value) {
                return Err(DatabaseError::rail(
                    Rail::Build,
                    "SQLite cannot be configured",
                ));
            }
        }
        // Ours as well, WF-031: SQLite's temporary data stays in memory. That is the copy `VACUUM` makes, statement
        // journals, and sorts and transient indices that outgrow the page cache. SQLite's default is a file in
        // `/var/tmp` or `/tmp`. The wallet process may make no file there (`06` §7), so the `VACUUM` after
        // `encryptwallet` of a wallet bigger than the cache failed. The wallet's records, keys among them, must not
        // go there either.
        let temp_store = conn
            .pragma_update(None, "temp_store", 2)
            .and_then(|()| conn.pragma_query_value(None, "temp_store", |row| row.get::<_, i64>(0)));
        if !matches!(temp_store, Ok(2)) {
            return Err(DatabaseError::rail(
                Rail::Build,
                "SQLite cannot be configured",
            ));
        }
        if matches!(kind, Kind::Copy { .. }) {
            return Ok(());
        }

        if conn.is_readonly("main").map_err(|_| {
            DatabaseError::load("SQLiteDatabase: Database opened in readonly mode but read-write permissions are needed")
        })? {
            return Err(DatabaseError::load(
                "SQLiteDatabase: Database opened in readonly mode but read-write permissions are needed",
            ));
        }
        set_pragma(
            conn,
            "locking_mode",
            "exclusive",
            "Unable to change database locking mode to exclusive",
        )?;
        exec(conn, "BEGIN EXCLUSIVE TRANSACTION")
            .map_err(|_| DatabaseError::load(Self::lock_text(settings)))?;
        exec(conn, "COMMIT").map_err(|c| {
            DatabaseError::load(format!(
                "SQLiteDatabase: Unable to end exclusive lock transaction: {}\n",
                errstr(c)
            ))
        })?;
        set_pragma(conn, "fullfsync", "true", "Failed to enable fullfsync")?;

        if Self::table_exists(conn)? {
            return Ok(());
        }
        if mode == OpenMode::Existing {
            // Core makes the table in any file with the right header (W3). WF-173: not in a file we did not create.
            return Err(DatabaseError::rail(
                Rail::Hostile,
                "The wallet file has no table of records",
            ));
        }
        exec(conn, CREATE_TABLE).map_err(|c| {
            DatabaseError::load(format!(
                "SQLiteDatabase: Failed to create new database: {}\n",
                errstr(c)
            ))
        })?;
        set_pragma(
            conn,
            "application_id",
            &settings.network.application_id().cast_signed().to_string(),
            "Failed to set the application id",
        )?;
        set_pragma(
            conn,
            "user_version",
            &WALLET_SCHEMA_VERSION.to_string(),
            "Failed to set the wallet schema version",
        )
    }

    fn table_exists(conn: &Connection) -> Result<bool, DatabaseError> {
        let mut statement = prepare(
            conn,
            "SELECT name FROM sqlite_master WHERE type='table' AND name='main'",
        )
        .map_err(|c| {
            DatabaseError::load(format!(
                "SQLiteDatabase: Failed to prepare statement to check table existence: {}\n",
                errstr(c)
            ))
        })?;
        let mut rows = statement.raw_query();
        match rows.next() {
            Ok(row) => Ok(row.is_some()),
            // Core finalizes the statement first, and a statement that failed fails there too
            // (`core:src/wallet/sqlite.cpp:319-322`).
            Err(error) => Err(DatabaseError::load(format!(
                "SQLiteDatabase: Failed to finalize statement checking table existence: {}\n",
                errstr(code(&error))
            ))),
        }
    }

    /// `Filename` (`core:src/wallet/sqlite.h`): the path of the file as the texts have it.
    pub fn file_name(&self) -> String {
        match &self.kind {
            Kind::File(place) => path_text(&place.file),
            Kind::Memory => String::new(),
            Kind::Copy { shown, .. } => path_text(shown),
        }
    }

    /// `Files` (`core:src/wallet/sqlite.h:159-165`): the data file and the journal.
    pub fn files(&self) -> Vec<PathBuf> {
        match &self.kind {
            Kind::File(place) => vec![place.file.clone(), place.journal()],
            Kind::Memory | Kind::Copy { .. } => Vec::new(),
        }
    }

    /// The log lines of this database go to this log.
    pub fn log(&self) -> &Log {
        &self.settings.log
    }

    /// Whether there is a connection: `Close` was not called, and no reopening failed.
    pub fn is_open(&self) -> bool {
        self.handle.try_borrow().is_ok_and(|h| h.is_some())
    }

    /// `HasActiveTxn` (`core:src/wallet/sqlite.cpp:391-395`).
    pub fn has_active_txn(&self) -> bool {
        self.with(|conn| !conn.is_autocommit()).unwrap_or(false)
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> T) -> Option<T> {
        let handle = self.handle.try_borrow().ok()?;
        handle.as_ref().map(|h| f(&h.conn))
    }

    /// `ReadPragmaInteger` (`core:src/wallet/sqlite.cpp:73-94`).
    fn read_pragma_integer(
        conn: &Connection,
        key: &str,
        description: &str,
    ) -> Result<i64, DatabaseError> {
        let verify = |text: String| DatabaseError::core(DatabaseStatus::FailedVerify, text);
        let mut statement = prepare(conn, &format!("PRAGMA {key}")).map_err(|c| {
            verify(format!(
                "SQLiteDatabase: Failed to prepare the statement to fetch {description}: {}",
                errstr(c)
            ))
        })?;
        let failed = |c: i32| {
            verify(format!(
                "SQLiteDatabase: Failed to fetch {description}: {}",
                errstr(c)
            ))
        };
        let mut rows = statement.raw_query();
        match rows.next() {
            Ok(Some(row)) => match row.get_ref(0) {
                Ok(ValueRef::Integer(value)) => Ok(value),
                _ => Err(failed(rusqlite::ffi::SQLITE_MISMATCH)),
            },
            Ok(None) => Err(failed(rusqlite::ffi::SQLITE_DONE)),
            Err(error) => Err(failed(code(&error))),
        }
    }

    /// `Verify` (`core:src/wallet/sqlite.cpp:191-246`): the application id, the schema version and
    /// `PRAGMA integrity_check`.
    pub fn verify(&self) -> Result<(), DatabaseError> {
        self.with(|conn| Self::verify_connection(conn, self.settings.network))
            .unwrap_or_else(|| Err(not_open()))
    }

    fn verify_connection(conn: &Connection, network: MessageStart) -> Result<(), DatabaseError> {
        let verify = |text: String| DatabaseError::core(DatabaseStatus::FailedVerify, text);
        let id = Self::read_pragma_integer(conn, "application_id", "the application id")?;
        let [.., a, b, c, d] = id.to_be_bytes();
        check_application_id(u32::from_be_bytes([a, b, c, d]), network)?;
        let version =
            Self::read_pragma_integer(conn, "user_version", "sqlite wallet schema version")?;
        check_schema_version(version)?;

        let mut statement = prepare(conn, "PRAGMA integrity_check").map_err(|c| {
            verify(format!(
                "SQLiteDatabase: Failed to prepare statement to verify database: {}",
                errstr(c)
            ))
        })?;
        let mut rows = statement.raw_query();
        let mut error = String::new();
        loop {
            match rows.next() {
                Ok(None) => break,
                Ok(Some(row)) => match row.get_ref(0) {
                    Ok(ValueRef::Text(b"ok")) => {}
                    Ok(ValueRef::Text(text)) => {
                        if error.is_empty() {
                            error.push_str("Failed to verify database\n");
                        }
                        error.push_str(&String::from_utf8_lossy(text));
                        error.push('\n');
                    }
                    _ => {
                        // `sqlite3_errstr(SQLITE_ROW)`, as Core has it.
                        error = format!(
                            "SQLiteDatabase: Failed to read database verification error: {}",
                            errstr(rusqlite::ffi::SQLITE_ROW)
                        );
                        break;
                    }
                },
                Err(e) => {
                    error = format!(
                        "SQLiteDatabase: Failed to execute statement to verify database: {}",
                        errstr(code(&e))
                    );
                    break;
                }
            }
        }
        if error.is_empty() {
            Ok(())
        } else {
            Err(verify(error))
        }
    }

    /// The hostile-file check (WF-173) of what is in the file, with [`Database::verify`] in it when that is asked for:
    /// the schema is Core's table and its index and nothing else, and every key and value is a byte string.
    ///
    /// What is there beside the table is refused first. An index of somebody's can have an expression, and
    /// `PRAGMA integrity_check` works it out for every record.
    pub fn check_contents(&self, verify: bool) -> Result<(), DatabaseError> {
        let schema = self
            .with(Self::check_schema)
            .unwrap_or_else(|| Err(not_open()))?;
        if verify {
            self.verify()?;
        }
        schema?;
        self.with(Self::check_records)
            .unwrap_or_else(|| Err(not_open()))
    }

    /// The outer error is that there is something that is not Core's. The inner one, a schema that cannot be read or has
    /// no table, can be damage, and then [`Database::verify`] has Core's text for it.
    fn check_schema(conn: &Connection) -> Result<Result<(), DatabaseError>, DatabaseError> {
        match Self::is_anything_foreign(conn) {
            Ok(false) => Ok(Ok(())),
            Ok(true) => Err(DatabaseError::rail(
                Rail::Hostile,
                "The wallet file holds something beside Core's table of records",
            )),
            Err(error) => Ok(Err(error)),
        }
    }

    /// Whether there is anything beside Core's table and its index. An error is that one of these is missing, or that
    /// the schema cannot be read.
    fn is_anything_foreign(conn: &Connection) -> Result<bool, DatabaseError> {
        let mut statement =
            prepare(conn, "SELECT type, name, tbl_name, sql FROM sqlite_master").map_err(unread)?;
        let mut rows = statement.raw_query();
        let (mut table, mut index) = (false, false);
        while let Some(row) = rows.next().map_err(|e| unread(code(&e)))? {
            let column = |i: usize| row.get_ref(i).map_err(|e| unread(code(&e)));
            match (column(0)?, column(1)?, column(2)?, column(3)?) {
                (
                    ValueRef::Text(b"table"),
                    ValueRef::Text(b"main"),
                    ValueRef::Text(b"main"),
                    ValueRef::Text(sql),
                ) if !table && sql == CREATE_TABLE.as_bytes() => table = true,
                (
                    ValueRef::Text(b"index"),
                    ValueRef::Text(b"sqlite_autoindex_main_1"),
                    ValueRef::Text(b"main"),
                    ValueRef::Null,
                ) if !index => index = true,
                _ => return Ok(true),
            }
        }
        if !(table && index) {
            return Err(DatabaseError::rail(
                Rail::Hostile,
                "The wallet file has no table of records",
            ));
        }
        Ok(false)
    }

    /// Every key and value is a byte string.
    fn check_records(conn: &Connection) -> Result<(), DatabaseError> {
        let mut statement = prepare(
            conn,
            "SELECT 1 FROM main WHERE typeof(key) <> 'blob' OR typeof(value) <> 'blob' LIMIT 1",
        )
        .map_err(unread)?;
        let mut rows = statement.raw_query();
        if rows.next().map_err(|e| unread(code(&e)))?.is_some() {
            return Err(DatabaseError::rail(
                Rail::Hostile,
                "The wallet file holds a record that is not a byte string",
            ));
        }
        Ok(())
    }

    /// `Rewrite` (`core:src/wallet/sqlite.cpp:349-354`): `VACUUM`. Only before and after `encryptwallet` (WF-030).
    ///
    /// Ours: a failure is a warning in `debug.log`, where Core says nothing. After `encryptwallet`, the free space of
    /// the file can then still hold the unencrypted keys (WF-031).
    pub fn rewrite(&self) -> bool {
        match self.with(|conn| exec(conn, "VACUUM")) {
            Some(Ok(())) => true,
            Some(Err(c)) => {
                self.settings.log.warning(format!(
                    "SQLiteDatabase: Unable to rewrite the wallet file: {}",
                    errstr(c)
                ));
                false
            }
            None => false,
        }
    }

    /// From here to the close, what is deleted is overwritten with zeros where it is in the file (WF-179). Only before
    /// `encryptwallet`.
    ///
    /// That is no [`Database::rewrite`]: SQLite does not overwrite what it leaves behind when it moves a record to another page. So
    /// the file is rewritten first, for the copies of before, and again at the end.
    pub fn overwrite_deleted(&self) -> Result<(), DatabaseError> {
        self.with(|conn| {
            conn.pragma_update(None, "secure_delete", 1)
                .and_then(|()| {
                    conn.pragma_query_value(None, "secure_delete", |row| row.get::<_, i64>(0))
                })
                .is_ok_and(|now| now == 1)
        })
        .ok_or_else(not_open)?
        .then_some(())
        .ok_or_else(|| DatabaseError::rail(Rail::Build, "SQLite cannot be configured"))
    }

    /// Writes the header as it is, so that a journal somebody left beside the file is SQLite's to remove at the close.
    pub(crate) fn adopt_journal(&self) -> Result<(), DatabaseError> {
        self.with(|conn| {
            let version = WALLET_SCHEMA_VERSION.to_string();
            set_pragma(
                conn,
                "user_version",
                &version,
                "Failed to set the wallet schema version",
            )
        })
        .unwrap_or_else(|| Err(not_open()))
    }

    /// `Backup` (`core:src/wallet/sqlite.cpp:356-381`): every page, through SQLite's backup API. `false` is
    /// `Error: Wallet backup failed!`.
    ///
    /// Stricter than Core: a destination that is a file this process has open, under whatever name, or this wallet's
    /// journal is refused before anything is opened (WF-006); so are the empty name and `:memory:`, with which Core makes
    /// a database that is gone afterwards and reports success. A new file is made for its owner alone.
    pub fn backup(&self, destination: &Path) -> bool {
        // Held until the copy is whole: no other thread opens the destination as a wallet meanwhile.
        let list = open_files();
        self.backup_with(destination, &list)
    }

    /// [`Database::backup`] with the list held.
    fn backup_with(&self, destination: &Path, list: &OpenFiles) -> bool {
        let Ok(handle) = self.handle.try_borrow() else {
            return false;
        };
        let Some(handle) = handle.as_ref() else {
            return false;
        };
        if destination.as_os_str().is_empty() || destination.as_os_str() == ":memory:" {
            return false;
        }
        match FileId::at(destination) {
            Ok(Some(id)) if list.contains(id) => return false,
            Ok(Some(id)) => {
                if let Kind::File(place) = &self.kind
                    && matches!(FileId::at(&place.journal()), Ok(Some(journal)) if journal == id)
                {
                    return false;
                }
            }
            Ok(None) => {
                let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
                // When this fails, SQLite's open does, or an existing file was not seen: it decides.
                let _ = rustix::fs::open(destination, flags, Mode::RUSR | Mode::WUSR);
            }
            Err(_) => return false,
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
        let Ok(mut copy) = Connection::open_with_flags(destination, flags) else {
            return false;
        };
        if copy.busy_timeout(Duration::ZERO).is_err() {
            return false;
        }
        let backup = match Backup::new(&handle.conn, &mut copy) {
            Ok(backup) => backup,
            Err(error) => {
                self.settings.log.warning(format!(
                    "Unable to begin sqlite backup: {}",
                    errstr(code(&error))
                ));
                return false;
            }
        };
        let failed = match backup.step(-1) {
            Ok(StepResult::Done) => None,
            Ok(StepResult::Busy) => Some(rusqlite::ffi::SQLITE_BUSY),
            Ok(StepResult::Locked) => Some(rusqlite::ffi::SQLITE_LOCKED),
            Ok(_) => Some(rusqlite::ffi::SQLITE_OK),
            Err(error) => Some(code(&error)),
        };
        drop(backup);
        if let Some(c) = failed {
            self.settings
                .log
                .warning(format!("Unable to continue sqlite backup: {}", errstr(c)));
            return false;
        }
        copy.close().is_ok()
    }

    /// [`Database::backup`] into a file the launcher opened for the call, read-write and as it was (`spec/06-security.md`
    /// SE-053): this process may not open the client's path. SQLite's copy is made at `scratch`, in the process's own
    /// folders, and its bytes then replace what the file holds. What SQLite would find wrong with the destination at the
    /// first step of Core's backup (`core:src/wallet/sqlite.cpp:371-377`) is found first, with Core's warning: a file that
    /// is not empty and does not begin with SQLite's header (`SQLITE_NOTADB`), and one another process holds a lock of
    /// SQLite's on (`SQLITE_BUSY`). As with a path, a file this process has open under whatever name, or this wallet's
    /// journal, is refused (WF-006), and a file that is no regular one.
    pub fn backup_into(&self, file: HandedFile, scratch: &Path) -> bool {
        // On the list: its descriptor is kept open, and nothing is done.
        let Ok(Some((mut file, metadata, list))) = file.keep() else {
            return false;
        };
        let id = FileId::of(&metadata);
        if let Kind::File(place) = &self.kind
            && matches!(FileId::at(&place.journal()), Ok(Some(journal)) if journal == id)
        {
            return false;
        }
        if !metadata.is_file() || matches!(FileId::at(scratch), Ok(Some(there)) if there == id) {
            return false;
        }
        let warn = |c: i32| {
            self.settings
                .log
                .warning(format!("Unable to continue sqlite backup: {}", errstr(c)));
        };
        if metadata.len() > 0 {
            // SQLite reads what is there of the first page, the rest as zeroes.
            let mut header = [0_u8; 16];
            let mut read = 0;
            while read < header.len() {
                match file.read_at(header.get_mut(read..).unwrap_or_default(), read as u64) {
                    Ok(0) => break,
                    Ok(n) => read += n,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        warn(rusqlite::ffi::SQLITE_IOERR);
                        return false;
                    }
                }
            }
            if &header != b"SQLite format 3\0" {
                warn(rusqlite::ffi::SQLITE_NOTADB);
                return false;
            }
        }
        match is_locked_file(&file) {
            Ok(false) => {}
            Ok(true) => {
                warn(rusqlite::ffi::SQLITE_BUSY);
                return false;
            }
            Err(_) => {
                warn(rusqlite::ffi::SQLITE_IOERR);
                return false;
            }
        }
        // One that a backup before left behind.
        let _ = fs::remove_file(scratch);
        let copied = self.backup_with(scratch, &list) && {
            let written = replace_with(&mut file, scratch);
            if let Err(error) = &written {
                let full = [Errno::NOSPC, Errno::DQUOT]
                    .iter()
                    .any(|errno| error.raw_os_error() == Some(errno.raw_os_error()));
                warn(if full {
                    rusqlite::ffi::SQLITE_FULL
                } else {
                    rusqlite::ffi::SQLITE_IOERR
                });
            }
            written.is_ok()
        };
        let _ = fs::remove_file(scratch);
        drop(file);
        drop(list);
        copied
    }

    /// `Close` (`core:src/wallet/sqlite.cpp:383-390`). Closing what is closed is no error.
    pub fn close(&self) -> Result<(), DatabaseError> {
        let Ok(mut handle) = self.handle.try_borrow_mut() else {
            return Err(close_error(rusqlite::ffi::SQLITE_BUSY));
        };
        self.statements_checked.set(false);
        match handle.take() {
            None => Ok(()),
            Some(handle) => handle.close().map_err(close_error),
        }
    }

    /// `Open` of a database that was closed (`core:src/wallet/sqlite.cpp:248-254`).
    pub fn reopen(&self) -> Result<(), DatabaseError> {
        if matches!(self.kind, Kind::Memory) {
            return Err(DatabaseError::load(
                "SQLiteDatabase: Cannot reopen an in-memory database",
            ));
        }
        let Ok(mut handle) = self.handle.try_borrow_mut() else {
            return Err(close_error(rusqlite::ffi::SQLITE_BUSY));
        };
        if handle.is_none() {
            *handle = Some(Self::connect(
                &self.kind,
                &self.settings,
                OpenMode::Existing,
            )?);
        }
        Ok(())
    }

    /// WF-178, after `encryptwallet`: closes the connection, so that SQLite removes the journal and the pages with plain
    /// keys that are still in it. An error when the journal stays: the file is not to be opened again then.
    pub fn close_with_journal(&self) -> Result<(), DatabaseError> {
        if self.writing.get() {
            return Err(close_error(rusqlite::ffi::SQLITE_BUSY));
        }
        self.close()?;
        if let Kind::File(place) = &self.kind
            && !matches!(fs::symlink_metadata(place.journal()), Err(e) if e.kind() == io::ErrorKind::NotFound)
        {
            return Err(DatabaseError::rail(
                Rail::Journal,
                format!(
                    "{} is still there after the wallet was closed. It can hold private keys from before the wallet was encrypted. The wallet is not opened again.",
                    path_text(&place.journal())
                ),
            ));
        }
        Ok(())
    }

    /// `MakeBatch` (`core:src/wallet/sqlite.cpp:402-416`).
    pub fn batch(&self) -> Result<Batch<'_>, DatabaseError> {
        if !self.statements_checked.get() {
            let prepared = self.with(|conn| {
                for sql in [READ, INSERT, OVERWRITE, DELETE, DELETE_PREFIX] {
                    prepare(conn, sql)?;
                }
                Ok::<(), i32>(())
            });
            match prepared {
                None => return Err(not_open()),
                Some(Err(c)) => {
                    return Err(DatabaseError::load(format!(
                        "SQLiteDatabase: Failed to setup SQL statements: {}\n",
                        errstr(c)
                    )));
                }
                Some(Ok(())) => self.statements_checked.set(true),
            }
        }
        Ok(Batch {
            db: self,
            txn: false,
        })
    }

    /// The device and inode of the file, for tests.
    #[cfg(test)]
    pub(crate) fn file_id(&self) -> Option<FileId> {
        let handle = self.handle.borrow();
        handle
            .as_ref()
            .and_then(|h| h.registration.as_ref())
            .map(Registration::id)
    }

    /// The connection, for tests.
    #[cfg(test)]
    pub(crate) fn connection<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        self.with(f).expect("open")
    }

    /// `SQliteExecHandler::Exec`.
    fn run(&self, sql: &str) -> Option<Result<(), i32>> {
        #[cfg(test)]
        if *self.blocked.borrow() == Some(sql) {
            return Some(Err(rusqlite::ffi::SQLITE_ERROR));
        }
        self.with(|conn| exec(conn, sql))
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.get_mut().take() {
            // A connection that does not close is left open, and the file on the list.
            let _ = handle.close();
        }
    }
}

pub(crate) fn not_open() -> DatabaseError {
    DatabaseError::load("SQLiteDatabase: The database is not open")
}

fn close_error(c: i32) -> DatabaseError {
    DatabaseError::load(format!(
        "SQLiteDatabase: Failed to close database: {}\n",
        errstr(c)
    ))
}

/// The application id check of `Verify`.
pub(crate) fn check_application_id(id: u32, network: MessageStart) -> Result<(), DatabaseError> {
    let expected = network.application_id();
    if id == expected {
        return Ok(());
    }
    Err(DatabaseError::core(
        DatabaseStatus::FailedVerify,
        format!("SQLiteDatabase: Unexpected application id. Expected {expected}, got {id}"),
    ))
}

/// The schema version check of `Verify`.
pub(crate) fn check_schema_version(version: i64) -> Result<(), DatabaseError> {
    if version == i64::from(WALLET_SCHEMA_VERSION) {
        return Ok(());
    }
    Err(DatabaseError::core(
        DatabaseStatus::FailedVerify,
        format!(
            "SQLiteDatabase: Unknown sqlite wallet schema version {version}. Only version {WALLET_SCHEMA_VERSION} is supported"
        ),
    ))
}

/// Why a batch did not do what it was asked. The text holds no record; what Core logs is logged already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchError {
    /// The database is closed, or is being reopened.
    NotOpen,
    /// Another batch has a transaction. Core waits for it.
    Busy,
    /// This batch has a transaction already, or has none, or SQLite rolled it back by itself.
    Transaction,
    /// SQLite's result code.
    Sqlite(i32),
    /// A key or a value is not a byte string, which no file that was opened by [`crate::rails`] holds.
    NotBytes,
    /// The record has no encoding: an extended key whose public key is not compressed, where Core asserts.
    NoEncoding,
}

impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOpen => f.write_str("the wallet file is not open"),
            Self::Busy => f.write_str("the wallet file is being written to"),
            Self::Transaction => f.write_str("the wallet file's transaction is in another state"),
            Self::Sqlite(c) => f.write_str(errstr(*c)),
            Self::NotBytes => f.write_str("a record is not a byte string"),
            Self::NoEncoding => f.write_str("a record has no encoding"),
        }
    }
}

impl std::error::Error for BatchError {}

/// Why a walk over records ended early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError<E> {
    /// The cursor could not be made. Core throws; the text is Core's.
    Cursor(DatabaseError),
    /// A step failed (`DatabaseCursor::Status::FAIL`).
    Step(BatchError),
    /// The caller stopped it.
    Stopped(E),
}

/// `GetNewPrefixCursor`'s range (`core:src/wallet/sqlite.cpp:625-643`): from the prefix to the prefix plus one, as a number.
/// There is no end when every byte is `ff`.
///
/// When the last byte is `ff` the end is longer than it need be, and the range can hold one key that does not have the
/// prefix: the next prefix without its last byte. Core asserts that a key has the prefix; the loader checks it.
fn prefix_range(prefix: &[u8]) -> (&[u8], Option<Vec<u8>>) {
    let mut end = prefix.to_vec();
    for byte in end.iter_mut().rev() {
        match byte.checked_add(1) {
            None => *byte = 0,
            Some(next) => {
                *byte = next;
                return (prefix, Some(end));
            }
        }
    }
    (prefix, None)
}

/// `SQLiteBatch`: reads and writes, each a transaction of its own unless the batch has one.
#[derive(Debug)]
pub struct Batch<'a> {
    db: &'a Database,
    txn: bool,
}

impl Batch<'_> {
    /// The database this batch writes to.
    pub fn database(&self) -> &Database {
        self.db
    }

    fn warn(&self, what: &str, c: i32) {
        self.db
            .settings
            .log
            .warning(format!("Unable to execute {what}: {}", errstr(c)));
    }

    fn bind(
        &self,
        statement: &mut Statement<'_>,
        index: usize,
        bytes: &[u8],
        what: &str,
    ) -> Result<(), BatchError> {
        // A byte string of no bytes is bound as one, not as NULL (WF-026): `rusqlite` binds a zero blob.
        statement.raw_bind_parameter(index, bytes).map_err(|e| {
            let c = code(&e);
            self.db
                .settings
                .log
                .warning(format!("Unable to bind {what} to statement: {}", errstr(c)));
            BatchError::Sqlite(c)
        })
    }

    /// `ReadKey` (`core:src/wallet/sqlite.cpp:470-494`). `None` when there is no such record.
    pub fn read(&self, key: &[u8]) -> Result<Option<SecretBytes>, BatchError> {
        self.db
            .with(|conn| {
                let mut statement = prepare(conn, READ).map_err(|c| {
                    self.warn("read statement", c);
                    BatchError::Sqlite(c)
                })?;
                self.bind(&mut statement, 1, key, "key")?;
                let mut rows = statement.raw_query();
                match rows.next() {
                    Ok(None) => Ok(None),
                    Ok(Some(row)) => match row.get_ref(0) {
                        Ok(ValueRef::Blob(value)) => Ok(Some(SecretBytes::new(value.to_vec()))),
                        _ => Err(BatchError::NotBytes),
                    },
                    Err(error) => {
                        self.warn("read statement", code(&error));
                        Err(BatchError::Sqlite(code(&error)))
                    }
                }
            })
            .unwrap_or(Err(BatchError::NotOpen))
    }

    /// `HasKey` (`core:src/wallet/sqlite.cpp:553-566`).
    pub fn exists(&self, key: &[u8]) -> Result<bool, BatchError> {
        self.read(key).map(|value| value.is_some())
    }

    /// A statement that writes, outside every other batch's transaction.
    fn execute(
        &self,
        sql: &str,
        parameters: &[(&[u8], &str)],
        what: &str,
    ) -> Result<(), BatchError> {
        if !self.txn && self.db.writing.get() {
            return Err(BatchError::Busy);
        }
        self.db
            .with(|conn| {
                // Some failures make SQLite roll the whole transaction back. What is written after that would be
                // written for good, one statement at a time.
                if self.txn && conn.is_autocommit() {
                    return Err(BatchError::Transaction);
                }
                let mut statement = prepare(conn, sql).map_err(|c| {
                    self.warn(what, c);
                    BatchError::Sqlite(c)
                })?;
                for (i, (bytes, name)) in parameters.iter().enumerate() {
                    self.bind(&mut statement, i.saturating_add(1), bytes, name)?;
                }
                match statement.raw_execute() {
                    Ok(_) => Ok(()),
                    Err(error) => {
                        self.warn(what, code(&error));
                        Err(BatchError::Sqlite(code(&error)))
                    }
                }
            })
            .unwrap_or(Err(BatchError::NotOpen))
    }

    /// `WriteKey` (`core:src/wallet/sqlite.cpp:496-528`). Without `overwrite` a record that is there is an error.
    pub fn write(&mut self, key: &[u8], value: &[u8], overwrite: bool) -> Result<(), BatchError> {
        self.execute(
            if overwrite { OVERWRITE } else { INSERT },
            &[(key, "key"), (value, "value")],
            "write statement",
        )
    }

    /// `EraseKey` (`core:src/wallet/sqlite.cpp:543-546`). Erasing what is not there is no error.
    pub fn erase(&mut self, key: &[u8]) -> Result<(), BatchError> {
        self.execute(DELETE, &[(key, "key")], "exec statement")
    }

    /// `ErasePrefix` (`core:src/wallet/sqlite.cpp:548-551`). An empty prefix is every record.
    pub fn erase_prefix(&mut self, prefix: &[u8]) -> Result<(), BatchError> {
        self.execute(DELETE_PREFIX, &[(prefix, "key")], "exec statement")
    }

    fn scan<E>(
        &self,
        sql: &str,
        range: &[(&[u8], &str)],
        text: &str,
        mut each: impl FnMut(&[u8], &[u8]) -> Result<(), E>,
    ) -> Result<(), ScanError<E>> {
        self.db
            .with(|conn| {
                let mut statement = prepare(conn, sql).map_err(|c| {
                    ScanError::Cursor(DatabaseError::load(format!(
                        "{text}: Failed to setup cursor SQL statement: {}\n",
                        errstr(c)
                    )))
                })?;
                for (i, (bytes, name)) in range.iter().enumerate() {
                    self.bind(&mut statement, i.saturating_add(1), bytes, name)
                        .map_err(ScanError::Step)?;
                }
                let mut rows = statement.raw_query();
                loop {
                    let row = match rows.next() {
                        Ok(None) => return Ok(()),
                        Ok(Some(row)) => row,
                        Err(error) => {
                            self.warn("cursor step", code(&error));
                            return Err(ScanError::Step(BatchError::Sqlite(code(&error))));
                        }
                    };
                    match (row.get_ref(0), row.get_ref(1)) {
                        (Ok(ValueRef::Blob(key)), Ok(ValueRef::Blob(value))) => {
                            each(key, value).map_err(ScanError::Stopped)?;
                        }
                        _ => return Err(ScanError::Step(BatchError::NotBytes)),
                    }
                }
            })
            .unwrap_or(Err(ScanError::Step(BatchError::NotOpen)))
    }

    /// `GetNewCursor` (`core:src/wallet/sqlite.cpp:607-620`): every record, in the file's order. `each` may use other
    /// methods of this database.
    pub fn for_each<E>(
        &self,
        each: impl FnMut(&[u8], &[u8]) -> Result<(), E>,
    ) -> Result<(), ScanError<E>> {
        self.scan(CURSOR, &[], "GetNewCursor", each)
    }

    /// Every record, by the bytes of the keys.
    pub(crate) fn for_each_sorted<E>(
        &self,
        each: impl FnMut(&[u8], &[u8]) -> Result<(), E>,
    ) -> Result<(), ScanError<E>> {
        self.scan(CURSOR_SORTED, &[], "GetNewCursor", each)
    }

    /// `GetNewPrefixCursor` (`core:src/wallet/sqlite.cpp:622-662`): the records of the prefix's range, which is the
    /// records with the prefix and, when its last byte is `ff`, possibly one more (a key that is one byte shorter).
    pub fn for_each_in_prefix_range<E>(
        &self,
        prefix: &[u8],
        each: impl FnMut(&[u8], &[u8]) -> Result<(), E>,
    ) -> Result<(), ScanError<E>> {
        let (start, end) = prefix_range(prefix);
        match &end {
            None => self.scan(
                CURSOR_FROM,
                &[(start, "prefix_start")],
                "SQLiteDatabase",
                each,
            ),
            Some(end) => self.scan(
                CURSOR_RANGE,
                &[(start, "prefix_start"), (end, "prefix_end")],
                "SQLiteDatabase",
                each,
            ),
        }
    }

    /// Whether this batch has a transaction.
    pub fn has_active_txn(&self) -> bool {
        self.txn
    }

    /// `TxnBegin` (`core:src/wallet/sqlite.cpp:664-677`).
    pub fn txn_begin(&mut self) -> Result<(), BatchError> {
        if self.txn {
            return Err(BatchError::Transaction);
        }
        if self.db.writing.get() {
            return Err(BatchError::Busy);
        }
        if self.db.has_active_txn() {
            return Err(BatchError::Transaction);
        }
        match self.db.run("BEGIN TRANSACTION") {
            None => Err(BatchError::NotOpen),
            Some(Ok(())) => {
                self.txn = true;
                self.db.writing.set(true);
                Ok(())
            }
            Some(Err(c)) => {
                self.db
                    .settings
                    .log
                    .warning("SQLiteBatch: Failed to begin the transaction");
                Err(BatchError::Sqlite(c))
            }
        }
    }

    fn end(&mut self) {
        self.txn = false;
        self.db.writing.set(false);
    }

    /// `TxnCommit` (`core:src/wallet/sqlite.cpp:679-691`). When it fails the batch still has its transaction.
    pub fn txn_commit(&mut self) -> Result<(), BatchError> {
        if !self.txn {
            return Err(BatchError::Transaction);
        }
        if !self.db.is_open() {
            return Err(BatchError::NotOpen);
        }
        if !self.db.has_active_txn() {
            return Err(BatchError::Transaction);
        }
        match self.db.run("COMMIT TRANSACTION") {
            None => Err(BatchError::NotOpen),
            Some(Ok(())) => {
                self.end();
                Ok(())
            }
            Some(Err(c)) => {
                self.db
                    .settings
                    .log
                    .warning("SQLiteBatch: Failed to commit the transaction");
                Err(BatchError::Sqlite(c))
            }
        }
    }

    /// `TxnAbort` (`core:src/wallet/sqlite.cpp:693-705`). A transaction SQLite rolled back by itself is over.
    pub fn txn_abort(&mut self) -> Result<(), BatchError> {
        if !self.txn {
            return Err(BatchError::Transaction);
        }
        if !self.db.is_open() {
            return Err(BatchError::NotOpen);
        }
        if !self.db.has_active_txn() {
            self.end();
            return Ok(());
        }
        match self.db.run("ROLLBACK TRANSACTION") {
            None => Err(BatchError::NotOpen),
            Some(Ok(())) => {
                self.end();
                Ok(())
            }
            Some(Err(c)) => {
                self.db
                    .settings
                    .log
                    .warning("SQLiteBatch: Failed to abort the transaction");
                Err(BatchError::Sqlite(c))
            }
        }
    }

    /// `RunWithinTxn` (`core:src/wallet/walletdb.cpp:1228-1250`): `f`, and then the commit; an abort when `f` fails.
    /// Core's log lines of it are debug lines of a category that is off, and are not logged.
    pub fn within_txn<T, E: From<BatchError>>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        self.txn_begin()?;
        match f(self) {
            Ok(value) => {
                self.txn_commit()?;
                Ok(value)
            }
            Err(error) => {
                // When this fails the transaction is still open, and the end of the batch deals with it.
                let _ = self.txn_abort();
                Err(error)
            }
        }
    }

    /// `Close` (`core:src/wallet/sqlite.cpp:418-468`), which the end of a batch does too. A transaction that was neither
    /// committed nor aborted is rolled back, with Core's log line; when that fails the connection is closed and opened
    /// again. When it cannot be opened again the database stays closed.
    pub fn close(mut self) -> Result<(), DatabaseError> {
        self.finish()
    }

    fn finish(&mut self) -> Result<(), DatabaseError> {
        if !self.txn {
            return Ok(());
        }
        let db = self.db;
        if !db.is_open() {
            // Closing the connection rolled the transaction back. Core opens it again here, for nobody.
            self.end();
            return Ok(());
        }
        let log = &db.settings.log;
        if self.txn_abort().is_ok() {
            log.warning("SQLiteBatch: Batch closed unexpectedly without the transaction being explicitly committed or aborted");
            return Ok(());
        }
        log.warning(
            "SQLiteBatch: Batch closed and failed to abort transaction, resetting db connection..",
        );
        if matches!(db.kind, Kind::Memory) {
            return Err(DatabaseError::load(
                "SQLiteDatabase: Cannot recover in-memory database connection",
            ));
        }
        db.close()?;
        self.end();
        db.reopen()
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.finish() {
            self.db.settings.log.warning(error.text);
        }
    }
}

#[cfg(test)]
mod tests;
