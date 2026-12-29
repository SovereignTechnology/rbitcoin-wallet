//! How a wallet is opened and closed: the safety rails of `spec/05` section 10, in the order of WF-019.
//!
//! 1. The filesystem rule (WF-174).
//! 2. The header of `wallet.dat`, read without SQLite (WF-020, WF-024).
//! 3. Whether another process has it locked or is at it (WF-172), the journal rule (WF-171), and that there is no
//!    `wallet.dat-wal`.
//! 4. A copy, and the audit of the copy when the records are not the ones we left (WF-170).
//! 5. The open marker (WF-172).
//! 6. Core's open and verification ([`crate::sqlite`]), and what the file holds (WF-173).
//! 7. With an audit: the records are still the copy's, now that the lock is held.
//!
//! The one program that may skip the audit is one that writes no record and keeps the sidecar's hash as it was: `dump`.

use std::cell::RefCell;
use std::convert::Infallible;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rbw_coreutil::{format_iso8601_date_time, hex_str, try_parse_hex};
use rbw_keys::hash::sha256;
use rusqlite::{Connection, OpenFlags};
use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use zeroize::Zeroizing;

use crate::dir::{DATA_FILE, DatabaseOptions, SQLITE_MAGIC, examine};
use crate::dump::records_hash;
use crate::error::{DatabaseError, DatabaseStatus, DbErrors, LoadMessage, Rail};
use crate::files::{FileId, PlainError, is_locked, open_files, read_plain};
use crate::load::{DescriptorCheck, LoadOptions, load_wallet};
use crate::log::{Log, LogLine};
use crate::path::{os_text, path_text};
use crate::records::MasterKey;
use crate::sqlite::{
    Database, JOURNAL_FILE, OpenMode, ScanError, Settings, check_application_id,
    check_schema_version, not_open, try_create_directories,
};
use crate::wallet_batch::WalletBatch;

mod restore;

pub use restore::{Backup, Restored, check_backup, check_restore, restore_file};

/// The directory of the sidecars, in the chain's data directory (WF-172).
pub const STATE_DIR: &str = "rbw-wallet-state";
const WAL_FILE: &str = "wallet.dat-wal";
/// The directory of the copies, in the chain's data directory (WF-170).
pub const COPIES_DIR: &str = "rbw-wallet-copies";
/// A sidecar is smaller than this (WF-172).
const SIDECAR_LIMIT: u64 = 4096;
/// How long a close waits for its turn (WF-172), and [`Restored::remove`]. The wallet of a close is locked until then, so
/// an open elsewhere has the turn only until it has seen that.
const TURN_WAIT: Duration = Duration::from_secs(10);

/// What the rails are told about a wallet.
#[derive(Debug, Clone)]
pub struct Rails {
    /// The wallet's name, for the name of the copy.
    pub wallet_name: String,
    /// The directory of the copies of this wallet and of no other one, whatever the name is that it is opened by: it is in
    /// `<network datadir>/rbw-wallet-copies`. Made when it is needed.
    pub copies_dir: PathBuf,
    /// `<network datadir>/rbw-wallet-state`, where the sidecars are. Made when it is needed.
    pub state_dir: PathBuf,
    /// Our version, for the sidecar.
    pub version: String,
    /// `-rbwallownetfs`.
    pub allow_network_fs: bool,
    /// `-rbwforcejournal` names this wallet.
    pub force_journal: bool,
}

/// What the audit of a copy needs.
#[derive(Clone, Copy)]
pub struct Audit<'a> {
    /// For the load.
    pub options: &'a LoadOptions,
    /// For the load.
    pub check: &'a dyn DescriptorCheck,
    /// With what text a wallet that holds private keys is refused, where none may be opened (`spec/06` SE-082). Here, so
    /// that no copy of it stays.
    pub refuse_keys: Option<&'a str>,
}

fn rail(rail: Rail, text: impl Into<String>) -> DatabaseError {
    DatabaseError::rail(rail, text)
}

fn missing(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// WF-174: the filesystems wallets are not opened on, by `f_type` (`sys:/usr/include/linux/magic.h`).
const REFUSED_FILESYSTEMS: [(u32, &str); 8] = [
    (0x6969, "NFS"),
    (0x517b, "SMB"),
    (0xff53_4d42, "CIFS"),
    (0xfe53_4d42, "SMB2"),
    (0x0102_1997, "9p"),
    (0x6573_5546, "FUSE"),
    (0x5346_414f, "AFS"),
    (0x00c3_6400, "Ceph"),
];

fn refused_filesystem(f_type: i128) -> Option<&'static str> {
    REFUSED_FILESYSTEMS
        .iter()
        .find(|(value, _)| f_type & 0xffff_ffff == i128::from(*value))
        .map(|(_, name)| *name)
}

#[cfg(test)]
thread_local! {
    /// The `f_type` this thread's tests see in place of the real one.
    static F_TYPE: std::cell::Cell<Option<i128>> = const { std::cell::Cell::new(None) };
}

/// The `f_type` of the path's filesystem, or of the nearest directory above it that is there.
fn f_type(path: &Path) -> io::Result<i128> {
    #[cfg(test)]
    if let Some(f_type) = F_TYPE.get() {
        return Ok(f_type);
    }
    let absolute = std::path::absolute(path)?;
    let mut at = absolute.as_path();
    loop {
        match rustix::fs::statfs(at) {
            Ok(found) => return Ok(i128::from(found.f_type)),
            Err(error @ (rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR)) => {
                at = at.parent().ok_or(error)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// The filesystem rule (WF-174).
fn check_filesystem(path: &Path, allow: bool) -> Result<(), DatabaseError> {
    let found = f_type(path).map_err(|e| {
        rail(
            Rail::Filesystem,
            format!(
                "The filesystem of {} cannot be told: {}",
                path_text(path),
                os_text(&e)
            ),
        )
    })?;
    match refused_filesystem(found) {
        Some(name) if !allow => Err(rail(
            Rail::Filesystem,
            format!(
                "{} is on a {name} filesystem. Locks do not keep other programs out there. A wallet on it is opened only with -rbwallownetfs.",
                path_text(path)
            ),
        )),
        _ => Ok(()),
    }
}

/// The checks of the header, on its first 100 bytes.
fn check_header(header: &[u8], settings: &Settings) -> Result<(), DatabaseError> {
    let Some(header) = header.first_chunk::<100>() else {
        return Err(Database::cannot_lock(settings));
    };
    if !header.starts_with(SQLITE_MAGIC) {
        return Err(Database::cannot_lock(settings));
    }
    let word = |at: usize| {
        header
            .get(at..)
            .and_then(|rest| rest.first_chunk::<4>())
            .map_or(0, |bytes| u32::from_be_bytes(*bytes))
    };
    if header.get(18..20) != Some(&[1, 1]) {
        return Err(rail(
            Rail::Wal,
            "The wallet file is not in SQLite's rollback journal mode. Bitcoin Core does not make such files.",
        ));
    }
    check_application_id(word(68), settings.network)?;
    check_schema_version(i64::from(word(60).cast_signed()))
}

/// The header of a file that no connection of ours has.
fn check_raw_file(file: &Path, settings: &Settings) -> Result<(), DatabaseError> {
    match fs::symlink_metadata(file) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return Err(rail(
                Rail::NotAFile,
                format!(
                    "{} is not a regular file. A wallet file is only opened by its own name: the journal beside another name would be another file.",
                    path_text(file)
                ),
            ));
        }
        Err(error) => return Err(cannot_read(file, &error)),
    }
    let mut header = Vec::new();
    match read_plain(file, |file, _| {
        file.take(100).read_to_end(&mut header).map(|_| ())
    }) {
        Ok(()) => check_header(&header, settings),
        Err(PlainError::OpenHere) => Err(Database::open_here(settings)),
        Err(PlainError::NotRegular) => Err(Database::cannot_lock(settings)),
        Err(PlainError::Io(error)) => Err(cannot_read(file, &error)),
    }
}

fn cannot_read(file: &Path, error: &io::Error) -> DatabaseError {
    DatabaseError::load(format!(
        "SQLiteDatabase: Failed to open database: {} [{}]\n",
        os_text(error),
        path_text(file)
    ))
}

/// Who has a wallet open (WF-172).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Marker {
    pid: u32,
    /// The process's start, in clock ticks after the boot.
    start: u64,
    boot: String,
    host: Vec<u8>,
    /// The SHA-256 of the canonical path of `wallet.dat`.
    path: [u8; 32],
    /// The file's number, and 0 when there was none yet. The sidecar outlives the wallet's directory, and what is there now can
    /// have been put there.
    inode: u64,
}

/// When the copies go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    /// Once the wallet has the master key with this hash.
    With([u8; 32]),
    /// As soon as they can be deleted: the wallet had its new key when that failed.
    Now,
}

/// The contents of the sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct State {
    version: String,
    records: Option<[u8; 32]>,
    /// The copies of the wallet are to go (WF-170).
    copies: Option<Due>,
    open: Option<Marker>,
}

/// Field 22 of `/proc/<pid>/stat`. `None` when there is no such process.
fn start_time(pid: &str) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The second field is the program's name, which can hold anything.
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_ascii_whitespace().nth(19)?.parse().ok()
}

fn boot_id() -> Option<String> {
    let text = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let text = text.trim();
    (text.len() == 36 && text.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        .then(|| text.to_owned())
}

/// What names a master key in the sidecar. Its salt is in it, so that no two have the same.
fn master_key_hash(key: &MasterKey) -> [u8; 32] {
    sha256(key.encode().expose())
}

fn path_hash(real: &Path) -> [u8; 32] {
    sha256(real.as_os_str().as_bytes())
}

impl Marker {
    fn of_this_process(real: &Path) -> Result<Self, DatabaseError> {
        let unknown = || {
            rail(
                Rail::Sidecar,
                "This process cannot be named in the wallet's open marker: /proc cannot be read",
            )
        };
        Ok(Self {
            pid: std::process::id(),
            start: start_time("self").ok_or_else(unknown)?,
            boot: boot_id().ok_or_else(unknown)?,
            host: rustix::system::uname().nodename().to_bytes().to_vec(),
            path: path_hash(real),
            inode: fs::metadata(real).map_or(0, |metadata| metadata.ino()),
        })
    }

    /// Whether this is a crash of ours: the same host, the same file, and a process that is gone. The text is why not.
    fn is_own_crash(&self, now: &Self) -> Result<(), &'static str> {
        if self.host != now.host {
            return Err("The last program that opened it was on another host");
        }
        if self.path != now.path {
            return Err("It was last opened at another path");
        }
        if self.inode == 0 || self.inode != now.inode {
            return Err("It is not the file that was last opened there");
        }
        if self.boot == now.boot && start_time(&self.pid.to_string()) == Some(self.start) {
            return Err("The program that opened it is still running");
        }
        Ok(())
    }
}

impl State {
    fn text(&self) -> String {
        let mut out = format!("rbw-state 1\nversion {}\n", self.version);
        if let Some(hash) = self.records {
            out.push_str(&format!("records {}\n", hex_str(&hash)));
        }
        match self.copies {
            None => {}
            Some(Due::With(hash)) => out.push_str(&format!("copies {}\n", hex_str(&hash))),
            Some(Due::Now) => out.push_str("copies now\n"),
        }
        if let Some(marker) = &self.open {
            out.push_str(&format!(
                "open {} {} {} {} {} {}\n",
                marker.pid,
                marker.start,
                marker.boot,
                hex_str(&marker.host),
                hex_str(&marker.path),
                marker.inode
            ));
        }
        out
    }

    fn parse(text: &str) -> Option<Self> {
        let hash = |text: &str| -> Option<[u8; 32]> { try_parse_hex(text)?.try_into().ok() };
        let mut lines = text.strip_suffix('\n')?.split('\n').peekable();
        if lines.next()? != "rbw-state 1" {
            return None;
        }
        let version = lines.next()?.strip_prefix("version ")?.to_owned();
        let mut state = Self {
            version,
            records: None,
            copies: None,
            open: None,
        };
        if let Some(line) = lines.next_if(|line| line.starts_with("records ")) {
            state.records = Some(hash(line.strip_prefix("records ")?)?);
        }
        if let Some(line) = lines.next_if(|line| line.starts_with("copies ")) {
            state.copies = Some(match line.strip_prefix("copies ")? {
                "now" => Due::Now,
                key => Due::With(hash(key)?),
            });
        }
        if let Some(line) = lines.next_if(|line| line.starts_with("open ")) {
            let mut fields = line.strip_prefix("open ")?.split(' ');
            state.open = Some(Marker {
                pid: fields.next()?.parse().ok()?,
                start: fields.next()?.parse().ok()?,
                boot: fields.next()?.to_owned(),
                host: try_parse_hex(fields.next()?)?,
                path: hash(fields.next()?)?,
                inode: fields.next()?.parse().ok()?,
            });
            if fields.next().is_some() {
                return None;
            }
        }
        lines.next().is_none().then_some(state)
    }
}

/// The sidecar of one wallet. It is not in the wallet's directory: users and Core's tests move `wallet.dat` away and expect an
/// empty directory (`core:test/functional/wallet_startup.py:43-44`).
#[derive(Debug, Clone)]
struct Sidecar {
    /// The wallet's directory.
    dir: PathBuf,
    /// The directory of the sidecar. A wallet has one of its own, so that a wallet's process can be kept from the others'.
    home: PathBuf,
}

const SIDECAR_FILE: &str = "state";
const SIDECAR_TEMPORARY: &str = "state.tmp";

/// The turn of one open, close or restore ([`Sidecar::turn`]), which ends when this is dropped.
struct Turn {
    home: OwnedFd,
}

impl Drop for Turn {
    fn drop(&mut self) {
        // A close alone would not end it while a child that is being started still has a copy of the descriptor.
        let _ = rustix::fs::flock(&self.home, FlockOperation::Unlock);
    }
}

/// Whether an `flock` that answered `lock` gives the turn. A filesystem that has no such lock gives every one: the wallet
/// itself is SQLite's to guard.
fn gives_turn(lock: rustix::io::Result<()>) -> io::Result<bool> {
    match lock {
        Ok(()) | Err(Errno::OPNOTSUPP | Errno::NOSYS) => Ok(true),
        Err(Errno::WOULDBLOCK) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// The directory of a sidecar. Its name is the hash of the canonical path of `wallet.dat`.
fn sidecar_home(state_dir: &Path, real: &Path) -> PathBuf {
    state_dir.join(hex_str(&path_hash(real)))
}

/// Where the sidecar is of the wallet in the directory `path`, which is there.
pub fn sidecar_path(state_dir: &Path, path: &Path) -> Result<PathBuf, DatabaseError> {
    Ok(sidecar_home(state_dir, &real_file(path)?).join(SIDECAR_FILE))
}

impl Sidecar {
    fn new(path: &Path, real: &Path, rails: &Rails) -> Self {
        Self {
            dir: path.to_path_buf(),
            home: sidecar_home(&rails.state_dir, real),
        }
    }

    fn path(&self) -> PathBuf {
        self.home.join(SIDECAR_FILE)
    }

    /// What it says. One that is not there, is too large or is not ours says nothing.
    fn read(&self) -> Option<State> {
        let path = self.path();
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            return None;
        }
        let text = read_plain(&path, |file, metadata| {
            let mut text = String::new();
            if metadata.len() < SIDECAR_LIMIT {
                file.take(SIDECAR_LIMIT).read_to_string(&mut text)?;
            }
            Ok(text)
        });
        State::parse(&text.ok()?)
    }

    fn failed(&self, error: &io::Error) -> DatabaseError {
        rail(
            Rail::Sidecar,
            format!(
                "{} cannot be written: {}",
                path_text(&self.path()),
                os_text(error)
            ),
        )
    }

    fn make_home(&self) -> io::Result<()> {
        if let Some(all) = self.home.parent() {
            private_dir(all)?;
        }
        private_dir(&self.home)
    }

    /// The turn to open the wallet, to close it or to restore it, with all that is read and written of the sidecar for it
    /// (WF-172). `None` when another process, or another thread, has it for longer than `wait`.
    ///
    /// SQLite's lock does not do for the sidecar, which is written before that lock is taken and after it is gone: of two
    /// opens at once the one that lost would put back what it had found, and the marker of the other would be gone. A
    /// restore has no such lock: a new wallet could be made in the file that it copies to.
    ///
    /// It is an `flock` of the sidecar's directory, which ends with the process ([`gives_turn`]). Linux sends such a lock of a
    /// directory to no NFS server (`linux:fs/nfs/dir.c:62-69`), so there it is a turn among the programs of one machine.
    fn turn(&self, wait: Duration) -> Result<Option<Turn>, DatabaseError> {
        let end = Instant::now() + wait;
        loop {
            let turn = self.try_turn();
            let again = match &turn {
                Ok(turn) => turn.is_none(),
                // `Restored::remove` took the directory away while it was made or opened.
                Err(error) => matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists
                ),
            };
            if !again || Instant::now() >= end {
                return turn.map_err(|e| self.failed(&e));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn try_turn(&self) -> io::Result<Option<Turn>> {
        self.make_home()?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let home = File::from(rustix::fs::open(&self.home, flags, Mode::empty())?);
        let lock = rustix::fs::flock(&home, FlockOperation::NonBlockingLockExclusive);
        let is_given = gives_turn(lock)?;
        // A lock of a directory that is gone is no turn: the next one that asks would have one too.
        let is_there = FileId::at(&self.home)? == Some(FileId::of(&home.metadata()?));
        Ok((is_given && is_there).then(|| Turn { home: home.into() }))
    }

    /// The turn of one that has the wallet open.
    fn wait_for_turn(&self) -> Result<Turn, DatabaseError> {
        self.turn(TURN_WAIT)?
            .ok_or_else(|| self.failed(&Errno::TIMEDOUT.into()))
    }

    /// The turn of one that takes away the wallet it made. Nobody has one when a connection has the wallet after all, or when
    /// another program is at it for longer than a close would wait.
    fn turn_to_remove(&self) -> io::Result<Turn> {
        let in_use = || io::Error::new(io::ErrorKind::ResourceBusy, "the wallet is in use");
        let turn = self.turn(TURN_WAIT).map_err(io::Error::other)?;
        let turn = turn.ok_or_else(in_use)?;
        match is_locked(&self.dir.join(DATA_FILE)) {
            Ok(true) | Err(PlainError::OpenHere) => Err(in_use()),
            _ => Ok(turn),
        }
    }

    /// Writes it through a temporary file, and waits until it is on the disk.
    fn write(&self, state: &State) -> Result<(), DatabaseError> {
        let text = state.text();
        if u64::try_from(text.len()).map_or(true, |len| len >= SIDECAR_LIMIT) {
            return Err(rail(
                Rail::Sidecar,
                "The wallet's sidecar would be too large",
            ));
        }
        let write = || -> io::Result<()> {
            self.make_home()?;
            let temporary = self.home.join(SIDECAR_TEMPORARY);
            match fs::remove_file(&temporary) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut file = create_private(&temporary)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, self.path())?;
            sync_dir(&self.home)
        };
        write().map_err(|e| self.failed(&e))
    }

    /// Puts back what was there before an open that failed.
    fn restore(&self, before: Option<&State>) -> Result<(), DatabaseError> {
        match before {
            Some(state) => self.write(state),
            None => match fs::remove_file(self.path()) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(self.failed(&e)),
                _ => Ok(()),
            },
        }
    }
}

/// A file that was not there, for its owner alone.
fn create_private(path: &Path) -> io::Result<File> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(File::from(rustix::fs::open(
        path,
        flags,
        Mode::RUSR | Mode::WUSR,
    )?))
}

/// The name of the copy that [`crate::sqlite::Database::backup_into`] makes before it fills the file of the call. It is
/// none of [`copies`].
const BACKUP_SCRATCH: &str = "rbw-backup.tmp";

/// Where [`crate::sqlite::Database::backup_into`] makes its copy: in the wallet's directory of copies (WF-170), one of the
/// process's own, which is made when it is not there.
pub fn backup_scratch(copies_dir: &Path) -> io::Result<PathBuf> {
    private_dir(copies_dir)?;
    Ok(copies_dir.join(BACKUP_SCRATCH))
}

/// A directory for its owner alone. It is made when it is not there.
fn private_dir(dir: &Path) -> io::Result<()> {
    let new = missing(dir);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    // Only when it is another one: a full ZFS dataset refuses every `chmod`, and `Restored::remove` must get its turn there.
    if fs::metadata(dir)?.mode() & 0o7777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    match dir.parent() {
        Some(parent) if new => sync_dir(parent),
        _ => Ok(()),
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(rustix::fs::fsync(rustix::fs::open(
        dir,
        flags,
        Mode::empty(),
    )?)?)
}

/// The wallet's name as the beginning of a file name. A `-` is escaped, so that no name is the beginning of another's.
fn escaped(name: &str) -> String {
    let mut out = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    if out.len() > 150 {
        // Longer than a file name may get. No escaped name holds a `%s`.
        return format!("%s{}", hex_str(&sha256(name.as_bytes())));
    }
    out
}

/// The escaped name of the wallet that a file is a copy of, by the file's name: that name, `-`, the time, and a number when
/// there were several in a second.
fn copied_wallet(file: &[u8]) -> Option<&[u8]> {
    let time = |rest: &[u8]| {
        let Some((time, number)) = rest.split_at_checked(16) else {
            return false;
        };
        let shape = time.iter().enumerate().all(|(i, b)| match i {
            8 => *b == b'T',
            15 => *b == b'Z',
            _ => b.is_ascii_digit(),
        });
        shape
            && match number.split_first() {
                None => true,
                Some((b'-', digits)) => !digits.is_empty() && digits.iter().all(u8::is_ascii_digit),
                Some(_) => false,
            }
    };
    // There is no `-` in an escaped name.
    let (name, rest) = file.split_at_checked(file.iter().position(|b| *b == b'-')?)?;
    let is_copy = time(rest.strip_prefix(b"-")?.strip_suffix(b".sqlite")?);
    is_copy.then_some(name)
}

/// The copies that were made of a wallet when it was opened by this name, and are still there, oldest first.
pub fn copies(copies_dir: &Path, wallet_name: &str) -> io::Result<Vec<PathBuf>> {
    let escaped = escaped(wallet_name);
    list_copies(copies_dir, |name| name == escaped.as_bytes())
}

fn list_copies(copies_dir: &Path, is_wanted: impl Fn(&[u8]) -> bool) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(copies_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        if copied_wallet(entry.file_name().as_bytes()).is_some_and(&is_wanted) {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Deletes the copies in the directory of a wallet but for one, whatever it was called when they were made: the same file
/// has a name in the wallet directory, a path, and more of them where there are links. What a backup left when its process
/// died goes with them. The answer is what was deleted.
fn delete_copies(copies_dir: &Path, keep: Option<&Path>) -> io::Result<Vec<PathBuf>> {
    let mut found = list_copies(copies_dir, |_| true)?;
    found.retain(|path| Some(path.as_path()) != keep);
    let scratch = copies_dir.join(BACKUP_SCRATCH);
    if !missing(&scratch) {
        found.push(scratch);
    }
    // One that cannot be deleted does not save the others.
    let deleted: Vec<io::Result<()>> = found.iter().map(fs::remove_file).collect();
    if !found.is_empty() {
        sync_dir(copies_dir)?;
    }
    deleted.into_iter().collect::<io::Result<()>>()?;
    Ok(found)
}

/// A copy that is deleted unless it is kept.
struct Copy {
    path: PathBuf,
    keep: bool,
}

impl Drop for Copy {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn copy_failed(dir: &Path, error: &io::Error) -> DatabaseError {
    rail(
        Rail::Copy,
        format!(
            "The wallet cannot be copied to {} before it is opened: {}",
            path_text(dir),
            os_text(error)
        ),
    )
}

/// A new file in the directory of the copies. Nothing is in it yet.
fn new_copy(rails: &Rails) -> Result<(Copy, File), DatabaseError> {
    let dir = &rails.copies_dir;
    let make = || -> io::Result<(Copy, File)> {
        private_dir(dir)?;
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let time: String = format_iso8601_date_time(i64::try_from(seconds).unwrap_or(0))
            .chars()
            .filter(|c| !matches!(c, '-' | ':'))
            .collect();
        let name = escaped(&rails.wallet_name);
        for number in 0..1000_u32 {
            let file = match number {
                0 => format!("{name}-{time}.sqlite"),
                _ => format!("{name}-{time}-{number}.sqlite"),
            };
            let path = dir.join(file);
            match create_private(&path) {
                Ok(file) => return Ok((Copy { path, keep: false }, file)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    };
    make().map_err(|e| copy_failed(dir, &e))
}

/// A copy of a file that no connection of ours has.
fn copy_plain(file: &Path, rails: &Rails, settings: &Settings) -> Result<Copy, DatabaseError> {
    let (copy, mut out) = new_copy(rails)?;
    let copied = read_plain(file, |from, _| {
        let mut buffer = Zeroizing::new(vec![0; 1 << 16]);
        loop {
            let len = from.read(&mut buffer)?;
            if len == 0 {
                break;
            }
            out.write_all(buffer.get(..len).unwrap_or_default())?;
        }
        out.sync_all()
    });
    match copied {
        Ok(()) => {}
        Err(PlainError::OpenHere) => return Err(Database::open_here(settings)),
        Err(PlainError::NotRegular) => return Err(Database::cannot_lock(settings)),
        Err(PlainError::Io(error)) => return Err(copy_failed(&rails.copies_dir, &error)),
    }
    sync_dir(&rails.copies_dir).map_err(|e| copy_failed(&rails.copies_dir, &e))?;
    Ok(copy)
}

fn hash_of(database: &Database) -> Result<[u8; 32], DatabaseError> {
    let batch = database.batch()?;
    records_hash(&batch).map_err(|error: ScanError<Infallible>| match error {
        ScanError::Cursor(error) => error,
        ScanError::Step(error) => rail(
            Rail::Copy,
            format!("The wallet's records cannot be read: {error}"),
        ),
        ScanError::Stopped(never) => match never {},
    })
}

/// The audit of a copy (WF-170 steps 2 to 4): the hash of its records, and whether they are the ones we left.
fn audit_copy(
    copy: &Path,
    shown: &Path,
    settings: &Settings,
    left: Option<[u8; 32]>,
    audit: &Audit<'_>,
) -> Result<([u8; 32], bool), DatabaseError> {
    let database = Database::open_copy(copy, shown, settings.clone())?;
    database.check_contents(true)?;
    let hash = hash_of(&database)?;
    if left == Some(hash) {
        return Ok((hash, true));
    }
    // The wallet is loaded again after this, with the same log lines. Those of the audit are only of use when there is
    // nothing after it.
    let lines: Arc<Mutex<Vec<LogLine>>> = Arc::default();
    let log = {
        let lines = Arc::clone(&lines);
        Log::new(move |line| {
            lines
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line);
        })
    };
    let batch = WalletBatch::new(&database)?;
    let error = match load_wallet(&batch, audit.options, audit.check, &log) {
        Ok(loaded) => match audit.refuse_keys {
            Some(text) if loaded.have_private_keys() => DatabaseError {
                status: DatabaseStatus::FailedLoad,
                text: text.to_owned(),
                rail: Some(Rail::Audit(DbErrors::LoadFail)),
            },
            _ => return Ok((hash, false)),
        },
        Err(result) => audit_error(result, &database.file_name(), settings),
    };
    for line in std::mem::take(&mut *lines.lock().unwrap_or_else(PoisonError::into_inner)) {
        settings.log.line(line);
    }
    Err(error)
}

fn audit_error(result: DbErrors, file: &str, settings: &Settings) -> DatabaseError {
    let text = match result.message(file, &settings.client_name) {
        Some(LoadMessage::Error(text) | LoadMessage::Warning(text)) => text,
        None => String::new(),
    };
    DatabaseError {
        status: DatabaseStatus::FailedLoad,
        text,
        rail: Some(Rail::Audit(result)),
    }
}

/// What a journal beside the wallet means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Journal {
    /// There is none.
    None,
    /// Our own crash, or the operator says so: SQLite may play it back.
    Recover,
}

/// The journal rule (WF-171).
fn check_journal(
    dir: &Path,
    state: Option<&State>,
    now: &Marker,
    rails: &Rails,
    settings: &Settings,
) -> Result<Journal, DatabaseError> {
    let wal = dir.join(WAL_FILE);
    if !missing(&wal) {
        // SQLite reads it whatever the header says (crate:libsqlite3-sys-0.39.1/sqlite3/sqlite3.c:62352-62380).
        return Err(rail(
            Rail::Wal,
            format!(
                "{} is there. Bitcoin Core does not make such files, and SQLite would take records from it.",
                path_text(&wal)
            ),
        ));
    }
    let journal = dir.join(JOURNAL_FILE);
    if missing(&journal) {
        return Ok(Journal::None);
    }
    if rails.force_journal {
        settings.log.warning(format!(
            "{} is there, and -rbwforcejournal says that no other program has the wallet open. It is played back.",
            path_text(&journal)
        ));
        return Ok(Journal::Recover);
    }
    let why = match state.and_then(|state| state.open.as_ref()) {
        None => "Another program has it open, or one stopped without closing it",
        Some(marker) => match marker.is_own_crash(now) {
            Ok(()) => {
                settings.log.warning(format!(
                    "{} is there from a process of ours that was stopped. It is played back.",
                    path_text(&journal)
                ));
                return Ok(Journal::Recover);
            }
            Err(why) => why,
        },
    };
    Err(rail(
        Rail::Journal,
        format!(
            "{} is there. {why}. Open the wallet there and close it, or, when no Bitcoin Core and no other program has it open, start with -rbwforcejournal=<wallet name>.",
            path_text(&journal)
        ),
    ))
}

/// A wallet that went through the rails and is open.
#[derive(Debug)]
pub struct OpenWallet {
    database: Database,
    sidecar: Sidecar,
    /// What the sidecar says after a close: the hash we found, until records that were audited are written.
    state: RefCell<State>,
    /// Where the wallet's copies are.
    copies_dir: PathBuf,
    /// The records were audited, or made by us.
    trusted: bool,
    /// There was a journal at the open, and what the sidecar said then.
    recovered: Option<Option<State>>,
    created: bool,
    copy: Option<PathBuf>,
}

impl OpenWallet {
    /// The database.
    pub fn database(&self) -> &Database {
        &self.database
    }

    /// Whether the file was made now.
    pub fn is_created(&self) -> bool {
        self.created
    }

    /// The copy that was made before this open, when there was one to keep (WF-170).
    pub fn copy(&self) -> Option<&Path> {
        self.copy.as_deref()
    }

    /// The records are not ours to vouch for: they come from a dump. The next open audits them.
    pub fn distrust(&mut self) {
        self.trusted = false;
        self.state.get_mut().records = None;
    }

    /// Writes down that the copies go with this master key, before the wallet gets it: they hold the keys under the old
    /// passphrase, or under none (WF-170). When the process dies between the two, the next open knows
    /// ([`Self::finish_deletion`]).
    pub fn copies_go_with(&self, key: &MasterKey) -> Result<(), DatabaseError> {
        let mut state = self.state.borrow().clone();
        // What is due from before stays due, also when the wallet does not get this key.
        if state.copies != Some(Due::Now) {
            state.copies = Some(Due::With(master_key_hash(key)));
        }
        self.sidecar.write(&state)?;
        self.state.replace(state);
        Ok(())
    }

    /// Whether copies are still there that had to go before. The sidecar says so too, unless it could not be written then: it
    /// can still have only the master key that they were to go with.
    pub fn owes_deletion(&self) -> bool {
        self.state.borrow().copies == Some(Due::Now)
    }

    /// Deletes the copies, once the master key of [`Self::copies_go_with`] is in the wallet. What fails is tried again at the
    /// next open.
    pub fn delete_copies(&self) -> Result<(), DatabaseError> {
        self.delete_copies_but(None)
    }

    /// Does what an earlier process has left, because it died or could not: the wallet has these master keys now. When the
    /// one that was written down is not among them, nothing was encrypted, and the copies stay. The one that was made at
    /// this open stays too: it is of the wallet as it is.
    pub fn finish_deletion<'a>(
        &self,
        keys: impl IntoIterator<Item = &'a MasterKey>,
    ) -> Result<(), DatabaseError> {
        let due = self.state.borrow().copies;
        match due {
            None => Ok(()),
            Some(Due::With(hash)) if !keys.into_iter().any(|key| master_key_hash(key) == hash) => {
                self.copies_are(None);
                Ok(())
            }
            Some(_) => self.delete_copies_but(self.copy()),
        }
    }

    /// Writes down what is left to do with them. When that fails, the next write of the sidecar says it, at the close at the
    /// latest.
    fn copies_are(&self, due: Option<Due>) {
        let mut state = self.state.borrow_mut();
        state.copies = due;
        let _ = self.sidecar.write(&state);
    }

    fn delete_copies_but(&self, keep: Option<&Path>) -> Result<(), DatabaseError> {
        let deleted = delete_copies(&self.copies_dir, keep);
        self.copies_are(deleted.is_err().then_some(Due::Now));
        deleted.map(drop).map_err(|error| {
            rail(
                Rail::Copy,
                format!(
                    "Copies in {} cannot be deleted: {}",
                    path_text(&self.copies_dir),
                    os_text(&error)
                ),
            )
        })
    }

    /// After an `encryptwallet`: closes the wallet, so that its journal goes, and opens it again (WF-178). No other process
    /// opens it in between.
    ///
    /// Without a turn it is closed all the same, because the journal can hold plain keys. It stays closed then, as it does
    /// when the journal is still there.
    pub fn close_and_reopen(&self) -> Result<(), DatabaseError> {
        let turn = self.sidecar.wait_for_turn();
        self.database.close_with_journal()?;
        let _turn = turn?;
        self.database.reopen()
    }

    /// The wallet that was made here, to be taken away again when it is not wanted.
    pub(crate) fn made(&self) -> Made {
        Made {
            sidecar: self.sidecar.clone(),
            file: FileId::at(&self.sidecar.dir.join(DATA_FILE)).ok().flatten(),
        }
    }

    /// Closes the wallet: the hash of its records, the connection, the journal that must be gone, and the sidecar without
    /// the open marker. When any of it fails the marker stays, and what is wrong is found at the next open.
    ///
    /// SQLite removes a journal only when it has used it itself. One that a crash left with nothing to play back is
    /// taken over by a write of the header. A wallet that was opened for reading is not written to: the journal stays, and
    /// with it the sidecar as it was, so that the next open finds what this one found.
    ///
    /// The sidecar of a wallet that [`OpenWallet::close_and_reopen`] left closed is not touched: another program can have
    /// opened it since.
    pub fn close(self) -> Result<(), DatabaseError> {
        let Self {
            database,
            sidecar,
            state,
            trusted,
            recovered,
            ..
        } = self;
        if !database.is_open() {
            return Err(not_open());
        }
        let mut state = state.into_inner();
        let journal = sidecar.dir.join(JOURNAL_FILE);
        if trusted {
            if recovered.is_some() && !missing(&journal) {
                database.adopt_journal()?;
            }
            state.records = Some(hash_of(&database)?);
        }
        // Until the marker is gone: another process can have the wallet from the moment the connection is closed.
        let _turn = sidecar.wait_for_turn()?;
        database.close()?;
        if !missing(&journal) {
            if let (false, Some(before)) = (trusted, recovered) {
                return sidecar.restore(before.as_ref());
            }
            return Err(rail(
                Rail::Journal,
                format!("{} is still there after the close", path_text(&journal)),
            ));
        }
        state.open = None;
        sidecar.write(&state)
    }
}

/// A wallet that we made ([`OpenWallet::made`]).
pub(crate) struct Made {
    sidecar: Sidecar,
    file: Option<FileId>,
}

impl Made {
    pub(crate) fn dir(&self) -> &Path {
        &self.sidecar.dir
    }

    /// Removes its files and, as Core's `remove` does, its directory when that is empty. The database must be closed.
    ///
    /// It is an error when another program has the wallet by then, and when another file is in the place of `wallet.dat`. All
    /// of it stays then, with the journal (WF-172).
    pub(crate) fn remove(&self) -> io::Result<()> {
        let _turn = self.sidecar.turn_to_remove()?;
        let Some(made) = self.file else {
            return Err(io::Error::other("which file it made is not known"));
        };
        let dir = self.dir();
        let file = dir.join(DATA_FILE);
        if FileId::at(&file)? != Some(made) {
            return Err(restore::not_the_file());
        }
        let files = [file, dir.join(JOURNAL_FILE), self.sidecar.path()];
        let removed = files.map(|file| restore::gone(fs::remove_file(file)));
        removed.into_iter().collect::<io::Result<()>>()?;
        match fs::remove_dir(dir) {
            // The directory was there before, with files of the user's.
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
            removed => restore::gone(removed),
        }
    }
}

/// `MakeDatabase` (`core:src/wallet/walletdb.cpp:1329-1403`) with the rails: opens the wallet in the directory `path`, or makes it.
/// Without an `audit` an existing wallet is for reading only.
pub fn make_database(
    path: &Path,
    options: &DatabaseOptions,
    rails: &Rails,
    settings: Settings,
    audit: Option<Audit<'_>>,
) -> Result<OpenWallet, DatabaseError> {
    if !missing(path) {
        check_filesystem(path, rails.allow_network_fs)?;
    }
    let there = examine(path, options, settings.network, &settings.log)?;
    check_filesystem(path, rails.allow_network_fs)?;
    let file = path.join(DATA_FILE);
    // A file that is not one of ours and is not empty goes the way of an existing one, and fails there.
    let existing = there || is_taken(&file);
    if existing {
        open_existing(path, options, rails, settings, audit)
    } else {
        create(path, options, rails, settings)
    }
}

/// Whether there is something at `file` that no new wallet is made in: anything but an empty file.
fn is_taken(file: &Path) -> bool {
    fs::symlink_metadata(file).is_ok_and(|m| m.len() > 0 || !m.is_file())
}

/// The canonical path of `wallet.dat`, whose directory is there.
fn real_file(path: &Path) -> Result<PathBuf, DatabaseError> {
    fs::canonicalize(path)
        .map(|dir| dir.join(DATA_FILE))
        .map_err(|e| cannot_read(path, &e))
}

fn open_existing(
    path: &Path,
    options: &DatabaseOptions,
    rails: &Rails,
    settings: Settings,
    audit: Option<Audit<'_>>,
) -> Result<OpenWallet, DatabaseError> {
    let file = path.join(DATA_FILE);
    check_raw_file(&file, &settings)?;
    let real = real_file(path)?;
    let sidecar = Sidecar::new(path, &real, rails);
    // A wallet that another process has open and has written to has a journal, and it is the lock that the user is to
    // hear about (`core:test/functional/feature_filelock.py`). It also keeps us from a copy of a file that is being
    // written to, and from the marker of its owner. One that is still at the open has no lock yet, but the turn.
    let Some(_turn) = sidecar.turn(Duration::ZERO)? else {
        return Err(Database::cannot_lock(&settings));
    };
    if matches!(is_locked(&file), Ok(true)) {
        return Err(Database::cannot_lock(&settings));
    }
    let before = sidecar.read();
    let marker = Marker::of_this_process(&real)?;
    let journal = check_journal(path, before.as_ref(), &marker, rails, &settings)?;
    let left = before.as_ref().and_then(|state| state.records);

    let mut copy = None;
    let mut audited = None;
    if let (Some(audit), Journal::None) = (&audit, journal) {
        let made = copy_plain(&file, rails, &settings)?;
        let (hash, ours) = audit_copy(&made.path, &file, &settings, left, audit)?;
        audited = Some(hash);
        if !ours {
            copy = Some(made);
        }
    }

    let state = State {
        version: rails.version.clone(),
        records: left,
        copies: before.as_ref().and_then(|state| state.copies),
        open: Some(marker),
    };
    sidecar.write(&state)?;
    let mut open = || -> Result<Database, DatabaseError> {
        let database = Database::open(path, settings.clone(), OpenMode::Existing)?;
        database.check_contents(options.verify)?;
        match (&audit, audited) {
            (None, _) => {}
            (Some(_), Some(hash)) => {
                if hash_of(&database)? != hash {
                    return Err(rail(
                        Rail::Copy,
                        "The wallet was changed while it was opened. Another program has it open.",
                    ));
                }
            }
            (Some(audit), None) => {
                // After a crash: only SQLite can say what the records are, so the copy is taken through it.
                let (made, out) = new_copy(rails)?;
                drop(out);
                if !database.backup(&made.path) {
                    return Err(rail(
                        Rail::Copy,
                        "The wallet cannot be copied after its journal was played back",
                    ));
                }
                let (_, ours) = audit_copy(&made.path, &file, &settings, left, audit)?;
                if !ours {
                    copy = Some(made);
                }
            }
        }
        Ok(database)
    };
    let database = match open() {
        Ok(database) => database,
        Err(error) => {
            // The wallet is not open. A marker from before stays as it was: it can be of a crash that is still to be
            // dealt with. When another thread came first, the marker is its own, and is the same.
            if error.rail != Some(Rail::OpenHere) {
                sidecar.restore(before.as_ref())?;
            }
            return Err(error);
        }
    };
    let copy = copy.map(|mut copy| {
        copy.keep = true;
        settings.log.info(format!(
            "The wallet was not last written by this program. A copy of it as it was found is in {}",
            path_text(&copy.path)
        ));
        copy.path.clone()
    });
    Ok(OpenWallet {
        database,
        sidecar,
        state: RefCell::new(state),
        copies_dir: rails.copies_dir.clone(),
        trusted: audit.is_some(),
        recovered: (journal == Journal::Recover).then_some(before),
        created: false,
        copy,
    })
}

fn create(
    path: &Path,
    options: &DatabaseOptions,
    rails: &Rails,
    settings: Settings,
) -> Result<OpenWallet, DatabaseError> {
    try_create_directories(path)?;
    let real = real_file(path)?;
    let sidecar = Sidecar::new(path, &real, rails);
    let Some(_turn) = sidecar.turn(Duration::ZERO)? else {
        return Err(Database::cannot_lock(&settings));
    };
    // The look for a wallet was before the turn: a restore can have put one there since.
    if is_taken(&real) {
        return Err(DatabaseError::core(
            DatabaseStatus::FailedAlreadyExists,
            format!(
                "Failed to create database path '{}'. Database already exists.",
                path_text(path)
            ),
        ));
    }
    let before = sidecar.read();
    let marker = Marker::of_this_process(&real)?;
    if check_journal(path, None, &marker, rails, &settings)? == Journal::Recover {
        // There is no file it could belong to.
        return Err(rail(
            Rail::Journal,
            format!(
                "{} is there without a wallet",
                path_text(&path.join(JOURNAL_FILE))
            ),
        ));
    }
    let state = State {
        version: rails.version.clone(),
        records: None,
        copies: None,
        open: Some(marker),
    };
    sidecar.write(&state)?;
    let open = || -> Result<(Database, State), DatabaseError> {
        let database = Database::open(path, settings, OpenMode::Create)?;
        database.check_contents(options.verify)?;
        // Now there is a file, and the marker can say which.
        let state = State {
            open: Some(Marker::of_this_process(&real)?),
            ..state
        };
        sidecar.write(&state)?;
        Ok((database, state))
    };
    match open() {
        Ok((database, state)) => Ok(OpenWallet {
            database,
            sidecar,
            state: RefCell::new(state),
            copies_dir: rails.copies_dir.clone(),
            trusted: true,
            recovered: None,
            created: true,
            copy: None,
        }),
        Err(error) => {
            sidecar.restore(before.as_ref())?;
            Err(error)
        }
    }
}

/// The hostile-file check (WF-173) of a file that is no wallet yet, such as the one `restorewallet` is given: on a copy, which is
/// deleted. With an `audit` the records are loaded too. A journal beside the file is not looked at: a backup has none.
pub fn check_file(
    file: &Path,
    rails: &Rails,
    settings: &Settings,
    audit: Option<Audit<'_>>,
) -> Result<(), DatabaseError> {
    let real = fs::canonicalize(file).map_err(|e| cannot_read(file, &e))?;
    check_raw_file(&real, settings)?;
    let copy = copy_plain(&real, rails, settings)?;
    if let Some(audit) = audit {
        audit_copy(&copy.path, file, settings, None, &audit)?;
        return Ok(());
    }
    let database = Database::open_copy(&copy.path, file, settings.clone())?;
    database.check_contents(true)
}

/// What the lock self-test found (WF-174).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockTest {
    /// The file is locked for this process: the filesystem enforces the lock.
    Enforced,
    /// This process got the lock too. The wallet must not be opened.
    NotEnforced,
}

/// The lock self-test, as the helper process runs it while the wallet process has the wallet open and is in no transaction. It is
/// of no use in the wallet process itself: there SQLite answers from its own list, and the file may not be opened twice
/// (WF-177), so that is an error.
pub fn lock_self_test(wallet_dat: &Path) -> Result<LockTest, DatabaseError> {
    let failed = |text: &str| {
        rail(
            Rail::Filesystem,
            format!("The lock cannot be tested: {text}"),
        )
    };
    let real = fs::canonicalize(wallet_dat).map_err(|e| failed(&os_text(&e)))?;
    let id = FileId::at(&real).map_err(|e| failed(&os_text(&e)))?;
    let list = open_files();
    if id.is_none_or(|id| list.contains(id)) {
        return Err(failed("this process has the wallet open"));
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_FULL_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let error = |e: rusqlite::Error| {
        failed(
            &e.sqlite_error()
                .map_or_else(|| "unknown".to_owned(), |e| e.to_string()),
        )
    };
    let conn = Connection::open_with_flags(&real, flags).map_err(error)?;
    conn.busy_timeout(Duration::ZERO).map_err(error)?;
    let answer = match conn.execute_batch("BEGIN EXCLUSIVE TRANSACTION") {
        Ok(()) => Ok(LockTest::NotEnforced),
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
            Ok(LockTest::Enforced)
        }
        Err(e) => Err(error(e)),
    };
    drop(conn);
    drop(list);
    answer
}

#[cfg(test)]
mod tests;
