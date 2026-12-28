//! The dump of a wallet's records as text: `bitcoin-wallet dump` and `createfromdump` (`core:src/wallet/dump.cpp`,
//! `spec/05` section 9). A dump holds the private keys of a wallet that is not encrypted.
//!
//! Different from Core: the dump file is made for its owner alone; a dump file that is a wallet this process has open
//! is not read (WF-177), and one that is not a regular file reads as empty, where Core reads a pipe; it is read whole,
//! where Core reads line by line, so that one memory cannot hold is refused; a commit that fails is an error.

use std::convert::Infallible;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use rbw_coreutil::{hex_str, is_hex, to_integral, try_parse_hex};
use rbw_keys::hash::HashWriter;
use rbw_keys::serialize::Sink;
use rustix::fs::{Mode, OFlags};
use zeroize::{Zeroize, Zeroizing};

use crate::dir::DatabaseOptions;
use crate::files::{PlainError, read_plain};
use crate::log::Log;
use crate::path::path_text;
use crate::rails::{Made, Rails, make_database};
use crate::sqlite::{Batch, BatchError, Database, ScanError, Settings};

/// `DUMP_MAGIC` (`core:src/wallet/dump.cpp:21`).
pub const MAGIC: &str = "BITCOIN_CORE_WALLET_DUMP";
/// `DUMP_VERSION` (`core:src/wallet/dump.cpp:22`).
pub const VERSION: u32 = 1;

/// A dump or a creation that failed, with Core's text.
///
/// Two of the texts hold what the dump file says, because Core's do: the key, or the value, that is not hexadecimal. A
/// value can be a private key with one wrong digit. They go to the caller who named the file and to nobody else.
#[derive(Clone, PartialEq, Eq)]
pub struct DumpError(String);

impl DumpError {
    /// The text, without a line end.
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for DumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DumpError(<redacted>)")
    }
}

impl std::error::Error for DumpError {}

fn error(text: impl Into<String>) -> DumpError {
    DumpError(text.into())
}

/// `fs::absolute`: the path below the working directory, not made normal.
fn absolute(path: &str) -> Result<PathBuf, DumpError> {
    let path = Path::new(path);
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    std::env::current_dir()
        .map(|dir| dir.join(path))
        .map_err(|e| error(e.to_string()))
}

/// `exists`, symbolic links followed.
fn exists(path: &Path) -> bool {
    fs::metadata(path).is_ok()
}

/// The line of a record: `<hex key>,<hex value>` and a line end.
fn record_line(key: &[u8], value: &[u8]) -> Zeroizing<String> {
    let mut key = hex_str(key);
    let mut value = hex_str(value);
    let mut line = Zeroizing::new(String::with_capacity(
        key.len().saturating_add(value.len()).saturating_add(2),
    ));
    line.push_str(&key);
    line.push(',');
    line.push_str(&value);
    line.push('\n');
    key.zeroize();
    value.zeroize();
    line
}

/// Where a dump goes.
struct Output {
    file: BufWriter<File>,
    hasher: HashWriter,
}

impl Output {
    fn line(&mut self, line: &str) -> io::Result<()> {
        self.hasher.put(line.as_bytes());
        self.file.write_all(line.as_bytes())
    }
}

/// `DumpWallet` (`core:src/wallet/dump.cpp:24-110`): every record of the database into a new file.
pub fn dump_wallet(database: &Database, dump_file: &str) -> Result<(), DumpError> {
    if dump_file.is_empty() {
        return Err(error(
            "No dump file provided. To use dump, -dumpfile=<filename> must be provided.",
        ));
    }
    let path = absolute(dump_file)?;
    if exists(&path) {
        return Err(error(format!(
            "File {} already exists. If you are sure this is what you want, move it out of the way first.",
            path_text(&path)
        )));
    }
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    let file = rustix::fs::open(&path, flags, Mode::RUSR | Mode::WUSR)
        .map_err(|_| error(format!("Unable to open {} for writing", path_text(&path))))?;
    let result = write_dump(database, File::from(file), &path);
    if result.is_err() {
        let _ = fs::remove_file(&path);
    }
    result
}

fn write_dump(database: &Database, file: File, path: &Path) -> Result<(), DumpError> {
    // Core does not look whether the writes succeed.
    let unwritten = |_: io::Error| error(format!("Unable to write to {}", path_text(path)));
    let mut out = Output {
        file: BufWriter::new(file),
        hasher: HashWriter::new(),
    };
    out.line(&format!("{MAGIC},{VERSION}\n"))
        .map_err(unwritten)?;
    out.line("format,sqlite\n").map_err(unwritten)?;
    let batch = database.batch().map_err(|e| error(e.text))?;
    batch
        .for_each(|key, value| out.line(&record_line(key, value)))
        .map_err(|e| match e {
            ScanError::Cursor(_) | ScanError::Step(BatchError::NotOpen) => {
                error("Error: Couldn't create cursor into database")
            }
            ScanError::Step(_) => error("Error reading next record from wallet database"),
            ScanError::Stopped(e) => unwritten(e),
        })?;
    let Output { mut file, hasher } = out;
    writeln!(file, "checksum,{}", hex_str(&hasher.get_hash())).map_err(unwritten)?;
    file.flush().map_err(unwritten)
}

/// The hash of the sidecar (WF-172): SHA-256 of the dump's record lines, sorted.
pub(crate) fn records_hash(batch: &Batch<'_>) -> Result<[u8; 32], ScanError<Infallible>> {
    let mut hasher = HashWriter::new();
    // The order of the keys' bytes is the order of the lines: a comma sorts before every hexadecimal digit.
    batch.for_each_sorted(|key, value| {
        hasher.put(record_line(key, value).as_bytes());
        Ok(())
    })?;
    Ok(hasher.get_sha256())
}

/// `std::getline` on a stream.
struct Text<'a> {
    rest: &'a [u8],
    good: bool,
}

impl<'a> Text<'a> {
    fn until(&mut self, delimiter: u8) -> &'a [u8] {
        if !self.good {
            return &[];
        }
        match self.rest.iter().position(|b| *b == delimiter) {
            Some(at) => {
                let (head, tail) = self.rest.split_at(at);
                self.rest = tail.get(1..).unwrap_or_default();
                head
            }
            None => {
                self.good = false;
                std::mem::take(&mut self.rest)
            }
        }
    }

    /// A key and its value.
    fn record(&mut self) -> (&'a [u8], &'a [u8]) {
        let key = self.until(b',');
        (key, self.until(b'\n'))
    }
}

fn hash_line(hasher: &mut HashWriter, key: &[u8], value: &[u8]) {
    hasher.put(key);
    hasher.put(b",");
    hasher.put(value);
    hasher.put(b"\n");
}

fn lossy(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

/// The text as hexadecimal, when it is (`IsHex`, which allows no spaces).
fn parse_hex(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(text).ok().filter(|t| is_hex(t))?;
    try_parse_hex(text).map(Zeroizing::new)
}

/// `CreateFromDump` (`core:src/wallet/dump.cpp:122-291`): a new wallet with the records of a dump. `wallet_path` is what
/// [`crate::dir::get_wallet_path`] answers for `name`. Nothing is loaded; a first load of it audits it, as any wallet
/// we did not write (WF-170).
///
/// Core prints the first text itself, with a line end.
pub fn create_from_dump(
    dump_file: &str,
    name: &str,
    wallet_path: &Path,
    rails: &Rails,
    settings: Settings,
) -> Result<(), DumpError> {
    if name.is_empty() {
        return Err(error("Wallet name cannot be empty"));
    }
    if dump_file.is_empty() {
        return Err(error(
            "No dump file provided. To use createfromdump, -dumpfile=<filename> must be provided.",
        ));
    }
    let path = absolute(dump_file)?;
    if !exists(&path) {
        return Err(error(format!(
            "Dump file {} does not exist.",
            path_text(&path)
        )));
    }
    let contents = match read_plain(&path, |file, metadata| {
        let len = usize::try_from(metadata.len()).unwrap_or(0);
        let mut contents = Zeroizing::new(Vec::new());
        contents.try_reserve_exact(len.saturating_add(1))?;
        file.read_to_end(&mut contents)?;
        Ok(contents)
    }) {
        Ok(contents) => contents,
        Err(PlainError::Io(e)) if e.kind() == io::ErrorKind::OutOfMemory => {
            return Err(error(format!(
                "Dump file {} is too large to be read into memory.",
                path_text(&path)
            )));
        }
        Err(PlainError::OpenHere) => {
            return Err(error(format!(
                "Dump file {} is a wallet that is loaded.",
                path_text(&path)
            )));
        }
        // A stream that cannot be read gives nothing.
        Err(PlainError::NotRegular | PlainError::Io(_)) => Zeroizing::new(Vec::new()),
    };
    let mut text = Text {
        rest: &contents,
        good: true,
    };
    let mut hasher = HashWriter::new();

    let (magic, version) = text.record();
    if magic != MAGIC.as_bytes() {
        return Err(error(format!(
            "Error: Dumpfile identifier record is incorrect. Got \"{}\", expected \"{MAGIC}\".",
            lossy(magic)
        )));
    }
    let number = std::str::from_utf8(version)
        .ok()
        .and_then(to_integral::<u32>);
    let Some(number) = number else {
        return Err(error(format!(
            "Error: Unable to parse version {} as a uint32_t",
            lossy(version)
        )));
    };
    if number != VERSION {
        return Err(error(format!(
            "Error: Dumpfile version is not supported. This version of bitcoin-wallet only supports version 1 dumpfiles. Got dumpfile with version {}",
            lossy(version)
        )));
    }
    hash_line(&mut hasher, magic, version);
    let (key, format) = text.record();
    if key != b"format" {
        return Err(error(format!(
            "Error: Dumpfile format record is incorrect. Got \"{}\", expected \"format\".",
            lossy(key)
        )));
    }
    if format != b"sqlite" {
        return Err(error(format!(
            "Error: Dumpfile specifies an unsupported database format ({}). Only sqlite database dumps are supported",
            lossy(format)
        )));
    }
    hash_line(&mut hasher, key, format);

    let options = DatabaseOptions {
        require_create: true,
        ..DatabaseOptions::default()
    };
    let log = settings.log.clone();
    let mut wallet =
        make_database(wallet_path, &options, rails, settings, None).map_err(|e| error(e.text))?;
    wallet.distrust();
    let made = wallet.made();
    let mut result = fill(wallet.database(), &mut text, hasher);
    let closed = wallet.close().map_err(|e| error(e.text));
    if result.is_ok() {
        result = closed;
    }
    if result.is_err() {
        take_away(&made, &log);
    }
    result
}

/// The wallet of an import that failed goes. When it has to stay, the log says so: it can hold the keys of the dump.
fn take_away(made: &Made, log: &Log) {
    if let Err(e) = made.remove() {
        log.warning(format!(
            "What a failed import made in {} cannot be removed: {e}",
            path_text(made.dir())
        ));
    }
}

fn fill(database: &Database, text: &mut Text<'_>, mut hasher: HashWriter) -> Result<(), DumpError> {
    let unwritten = |_: BatchError| error("Error: Unable to write record to new wallet");
    let mut batch = database.batch().map_err(|e| error(e.text))?;
    batch.txn_begin().map_err(unwritten)?;
    let mut checksum = [0; 32];
    while text.good {
        let (key, value) = text.record();
        if key == b"checksum" {
            checksum = std::str::from_utf8(value)
                .ok()
                .and_then(try_parse_hex)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| error("Error: Checksum is not the correct size"))?;
            break;
        }
        hash_line(&mut hasher, key, value);
        if key.is_empty() || value.is_empty() {
            continue;
        }
        let k = parse_hex(key)
            .ok_or_else(|| error(format!("Error: Got key that was not hex: {}", lossy(key))))?;
        let v = parse_hex(value).ok_or_else(|| {
            error(format!(
                "Error: Got value that was not hex: {}",
                lossy(value)
            ))
        })?;
        batch.write(&k, &v, true).map_err(unwritten)?;
    }
    let computed = hasher.get_hash();
    if checksum == [0; 32] {
        return Err(error("Error: Missing checksum"));
    }
    if checksum != computed {
        return Err(error(format!(
            "Error: Dumpfile checksum does not match. Computed {}, expected {}",
            hex_str(&computed),
            hex_str(&checksum)
        )));
    }
    batch.txn_commit().map_err(unwritten)
}

#[cfg(test)]
mod tests;
