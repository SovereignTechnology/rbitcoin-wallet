//! `debug.log`: Core's logger as far as the launcher needs it (`core:src/logging.cpp`, `core:src/logging.h`;
//! `spec/07-launcher.md` section 3.8).
//!
//! Lines are kept until the log is opened and written then, in the order they were logged and with the
//! format options that hold then, as Core does (`core:src/logging.cpp:54`, `:442`). The launcher is the only
//! writer of the file. Every line passes the secret check of `output.rs` on its way to the file and to the
//! console.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rbw_args::{ArgsError, ArgsManager};
use rbw_coreutil::format_iso8601_date_time;

use crate::hooks::Timestamp;
use crate::output::Console;

/// Core's log categories, `LOG_CATEGORIES_BY_STR` in the order of that map, which is the order of
/// `LogCategoriesString()` (`core:src/logging.cpp:179`, `core:src/logging.h:266`). The release build has no
/// `lock` category.
pub const LOG_CATEGORIES: [&str; 30] = [
    "addrman",
    "bench",
    "blockstorage",
    "cmpctblock",
    "coindb",
    "estimatefee",
    "http",
    "i2p",
    "ipc",
    "kernel",
    "leveldb",
    "mempool",
    "mempoolrej",
    "mining",
    "net",
    "privatebroadcast",
    "proxy",
    "prune",
    "qt",
    "rand",
    "reindex",
    "rpc",
    "scan",
    "selectcoins",
    "tor",
    "txpackages",
    "txreconciliation",
    "validation",
    "walletdb",
    "zmq",
];

/// `BCLog::Level` as far as the launcher logs (`core:src/util/log.h:52`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// `LogInfo`.
    Info,
    /// `LogWarning`.
    Warning,
    /// `LogError`.
    Error,
}

/// Where a line was logged: Core prints it under `-logsourcelocations` (`core:src/logging.cpp:424`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceLoc {
    /// The source file, from the workspace root.
    pub file: &'static str,
    /// The line.
    pub line: u32,
    /// The function, without its path: Core's `function_name_short()`.
    pub func: &'static str,
}

/// The name of the function `marker` is declared in, given `marker`'s type name: the last path segment
/// that is not a closure.
pub fn enclosing_function(marker: &'static str) -> &'static str {
    let mut path = marker.strip_suffix("::marker").unwrap_or(marker);
    while let Some(outer) = path.strip_suffix("::{{closure}}") {
        path = outer;
    }
    path.rsplit("::").next().unwrap_or(path)
}

/// The [`SourceLoc`] of the place it is written at.
macro_rules! here {
    () => {{
        fn marker() {}
        $crate::log::SourceLoc {
            file: file!(),
            line: line!(),
            func: $crate::log::enclosing_function(std::any::type_name_of_val(&marker)),
        }
    }};
}
pub(crate) use here;

/// The format and target options of Core's logger (`SetLoggingOptions`, `core:src/init/common.cpp:48`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogConfig {
    /// `m_print_to_file`: `-debuglogfile` is not negated.
    pub print_to_file: bool,
    /// `m_file_path`: `-debuglogfile`, default `debug.log`, relative to the chain's data directory.
    pub file_path: PathBuf,
    /// `m_print_to_console`: `-printtoconsole`, default on unless `-daemon`.
    pub print_to_console: bool,
    /// `-logtimestamps`, default on.
    pub timestamps: bool,
    /// `-logtimemicros`, default off.
    pub time_micros: bool,
    /// `-logthreadnames`, default off.
    pub thread_names: bool,
    /// `-logsourcelocations`, default off.
    pub source_locations: bool,
    /// `-loglevelalways`, default off.
    pub always_level: bool,
}

impl LogConfig {
    /// Reads the logging options. Port of `SetLoggingOptions` (`core:src/init/common.cpp:48`); an error is
    /// the one a getter throws for a `settings.json` value of the wrong type.
    pub fn from_args(args: &ArgsManager) -> Result<Self, ArgsError> {
        let file = args.get_path_arg("-debuglogfile", Path::new("debug.log"))?;
        Ok(LogConfig {
            print_to_file: !args.is_arg_negated("-debuglogfile"),
            file_path: args.abs_path_for_config_val(&file, true)?,
            print_to_console: args
                .get_bool_arg_or("-printtoconsole", !args.get_bool_arg_or("-daemon", false)?)?,
            timestamps: args.get_bool_arg_or("-logtimestamps", true)?,
            time_micros: args.get_bool_arg_or("-logtimemicros", false)?,
            thread_names: args.get_bool_arg_or("-logthreadnames", false)?,
            source_locations: args.get_bool_arg_or("-logsourcelocations", false)?,
            always_level: args.get_bool_arg_or("-loglevelalways", false)?,
        })
    }
}

/// One logged line before it is formatted (`util::log::Entry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// When it was logged.
    pub time: Timestamp,
    /// Its level.
    pub level: Level,
    /// The name Core gives the thread that logged it.
    pub thread: &'static str,
    /// Where it was logged.
    pub loc: SourceLoc,
    /// The message, as bytes: it may quote input that is not UTF-8.
    pub message: Vec<u8>,
}

/// The line Core writes for an entry: the timestamp, under their options the thread name and the source
/// location, the level prefix, the message with control characters escaped, a newline.
///
/// Port of `Logger::Format` with `LogTimestampStr`, `GetLogPrefix` and `LogEscapeMessage`
/// (`core:src/logging.cpp:416`, `:309`, `:352`, `:338`). The launcher logs without a category, and its
/// lines come from its one thread, which Core names `init` and, once it shuts down, `shutoff`
/// (`core:src/bitcoind.cpp:277`, `core:src/init.cpp:321`). A mock time (`-mocktime`) is not shown: the
/// launcher's clock is never mocked.
pub fn format_entry(config: &LogConfig, entry: &Entry) -> Vec<u8> {
    let mut line = Vec::new();
    if config.timestamps {
        let mut stamp = format_iso8601_date_time(entry.time.secs);
        if config.time_micros && !stamp.is_empty() {
            stamp.pop();
            stamp.push_str(&format!(".{:06}Z", entry.time.micros));
        }
        line.extend_from_slice(stamp.as_bytes());
        line.push(b' ');
    }
    if config.thread_names {
        line.extend_from_slice(format!("[{}] ", entry.thread).as_bytes());
    }
    if config.source_locations {
        let SourceLoc {
            file,
            line: number,
            func,
        } = entry.loc;
        line.extend_from_slice(format!("[{file}:{number}] [{func}] ").as_bytes());
    }
    // Without a category Info is implied, and with `-loglevelalways` the category is `all`.
    let level = match entry.level {
        Level::Info => "info",
        Level::Warning => "warning",
        Level::Error => "error",
    };
    if config.always_level {
        line.extend_from_slice(format!("[all:{level}] ").as_bytes());
    } else if entry.level != Level::Info {
        line.extend_from_slice(format!("[{level}] ").as_bytes());
    }
    for &byte in &entry.message {
        if (byte >= 32 || byte == b'\n') && byte != 0x7f {
            line.push(byte);
        } else {
            line.extend_from_slice(format!("\\x{byte:02x}").as_bytes());
        }
    }
    if line.last() != Some(&b'\n') {
        line.push(b'\n');
    }
    line
}

/// One log line of a child process, as the child wrote it to its standard error
/// (`spec/07-launcher.md` LA-214): `<category> <level> <message>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildLine<'a> {
    /// The child's name, which stands where Core prints the name of the thread that logged
    /// (`-logthreadnames`): the launcher does not know the child's threads.
    pub child: &'a str,
    /// Core's name for the logging category, or `all` for a line Core writes whatever `-debug` says.
    pub category: &'a str,
    /// Core's name for the level: `debug`, `info`, `warning` or `error`.
    pub level: &'a str,
    /// The message, escaped by the child as Core escapes a log message.
    pub message: &'a [u8],
}

impl<'a> ChildLine<'a> {
    /// Reads a line of a child's standard error, without its line feed: `None` for a line that is not
    /// of the form, which can only come from below the child's own code (LA-214).
    pub fn parse(child: &'a str, line: &'a [u8]) -> Option<Self> {
        let mut parts = line.splitn(3, |&byte| byte == b' ');
        let category = std::str::from_utf8(parts.next()?).ok()?;
        let level = std::str::from_utf8(parts.next()?).ok()?;
        let message = parts.next()?;
        let known = category == "all" || LOG_CATEGORIES.contains(&category);
        (known && matches!(level, "debug" | "info" | "warning" | "error")).then_some(ChildLine {
            child,
            category,
            level,
            message,
        })
    }
}

/// The line Core writes for a message of that category and level: the timestamp, under their options
/// the name of the child and the place the launcher relays it from, Core's prefix, the message.
///
/// Port of `Logger::Format` and `GetLogPrefix` (`core:src/logging.cpp:416`, `:352-376`) for a line that
/// has a category: a category's `debug` lines show the category alone, `[http] `; another level is
/// named beside it, `[http:warning] `; without a category `info` shows nothing and the others their
/// level, `[warning] `; `-loglevelalways` shows both always, `[all:info] `. The message is the child's
/// bytes. A conforming child has escaped them already, so that this writes them unchanged; a control
/// byte that is in them all the same is escaped here, as the child should have, because a child is
/// the less trusted end.
pub fn format_child_line(
    config: &LogConfig,
    time: Timestamp,
    loc: SourceLoc,
    line: &ChildLine<'_>,
) -> Vec<u8> {
    let mut out = Vec::new();
    if config.timestamps {
        let mut stamp = format_iso8601_date_time(time.secs);
        if config.time_micros && !stamp.is_empty() {
            stamp.pop();
            stamp.push_str(&format!(".{:06}Z", time.micros));
        }
        out.extend_from_slice(stamp.as_bytes());
        out.push(b' ');
    }
    if config.thread_names {
        out.extend_from_slice(format!("[{}] ", line.child).as_bytes());
    }
    if config.source_locations {
        out.extend_from_slice(format!("[{}:{}] [{}] ", loc.file, loc.line, loc.func).as_bytes());
    }
    let has_category = config.always_level || line.category != "all";
    if has_category || line.level != "info" {
        out.push(b'[');
        if has_category {
            out.extend_from_slice(line.category.as_bytes());
        }
        if config.always_level || !has_category || line.level != "debug" {
            if has_category {
                out.push(b':');
            }
            out.extend_from_slice(line.level.as_bytes());
        }
        out.extend_from_slice(b"] ");
    }
    for &byte in line.message {
        if byte >= 32 && byte != 0x7f {
            out.push(byte);
        } else {
            out.extend_from_slice(format!("\\x{byte:02x}").as_bytes());
        }
    }
    out.push(b'\n');
    out
}

/// Amount of `debug.log` to save at its end when shrinking (`core:src/logging.cpp:524`).
const RECENT_DEBUG_HISTORY_SIZE: u32 = 10 * 1_000_000;

/// If the log file is more than 10% bigger than 10 MB, cuts it down to its last 10 MB. Returns the warning
/// Core logs when it cannot seek.
///
/// Port of `ShrinkDebugFile` (`core:src/logging.cpp:519`).
pub fn shrink_debug_file(path: &Path) -> Option<&'static str> {
    let mut file = File::open(path).ok()?;
    // Special files (e.g. device nodes) may not have a size.
    let log_size = match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => metadata.len(),
        _ => 0,
    };
    if log_size <= u64::from(11 * (RECENT_DEBUG_HISTORY_SIZE / 10)) {
        return None;
    }
    // Restart the file with some of the end
    if file
        .seek(SeekFrom::End(-i64::from(RECENT_DEBUG_HISTORY_SIZE)))
        .is_err()
    {
        return Some("Failed to shrink debug log file: fseek(...) failed");
    }
    let mut recent = Vec::new();
    let _ = file
        .take(u64::from(RECENT_DEBUG_HISTORY_SIZE))
        .read_to_end(&mut recent);
    if let Ok(mut file) = File::create(path) {
        let _ = file.write_all(&recent);
    }
    None
}

/// The enabled categories and the checks of `-debug`, `-debugexclude` and `-loglevel`
/// (`core:src/init/common.cpp:62`, `:81`; `spec/07-launcher.md` section 3.8). The launcher logs nothing
/// under a category yet; the state is what `-shrinkdebugfile` defaults from and what later steps hand to
/// the processes that do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Categories {
    /// One bit per entry of [`LOG_CATEGORIES`]: `m_categories` (`core:src/logging.h:153`).
    enabled: u64,
}

/// `BCLog::ALL` over [`LOG_CATEGORIES`].
const ALL_CATEGORIES: u64 = (1 << LOG_CATEGORIES.len()) - 1;
/// `LogLevelsString()` (`core:src/logging.cpp:303`): the levels a user may set.
const LOG_LEVELS: &str = "info, debug, trace";

/// The bits a category string stands for: all for the empty string, `1` and `all`, one for a category,
/// none for the deprecated `libevent`. `None` for anything else.
///
/// Port of `GetLogCategory` (`core:src/logging.cpp:227`).
fn category_bits(name: &[u8]) -> Option<u64> {
    if name.is_empty() || name == b"1" || name == b"all" {
        return Some(ALL_CATEGORIES);
    }
    if let Some(index) = LOG_CATEGORIES.iter().position(|cat| cat.as_bytes() == name) {
        return Some(
            1u64.checked_shl(u32::try_from(index).unwrap_or(u32::MAX))
                .unwrap_or(0),
        );
    }
    (name == DEPRECATED_CATEGORY).then_some(0)
}

/// The category that Core still takes and warns about, once for each time it is named (`core:src/logging.cpp:236-239`).
const DEPRECATED_CATEGORY: &[u8] = b"libevent";
/// Core's warning for it.
pub(crate) const DEPRECATED_CATEGORY_TEXT: &[u8] =
    b"The logging category `libevent` is deprecated, does nothing, and will be removed in a future version";

fn unsupported(parts: &[&[u8]]) -> ArgsError {
    ArgsError::new(parts.concat())
}

impl Categories {
    /// Whether no category is enabled, which is `-shrinkdebugfile`'s default
    /// (`DefaultShrinkDebugFile`, `core:src/logging.cpp:174`).
    pub fn none_enabled(&self) -> bool {
        self.enabled == 0
    }

    /// The enabled categories, in the order of [`LOG_CATEGORIES`]: what a child process is told to log
    /// (`spec/06-security.md` section 3.1).
    pub fn enabled(&self) -> impl Iterator<Item = &'static str> + '_ {
        LOG_CATEGORIES
            .iter()
            .enumerate()
            .filter(|(index, _)| {
                self.enabled
                    .checked_shr(u32::try_from(*index).unwrap_or(u32::MAX))
                    .unwrap_or(0)
                    & 1
                    == 1
            })
            .map(|(_, name)| *name)
    }

    /// Applies `-debug` and `-debugexclude`. The error is Core's `Unsupported logging category %s=%s.` Returns how
    /// often [`DEPRECATED_CATEGORY_TEXT`] is to be logged.
    ///
    /// Port of `SetLoggingCategories` (`core:src/init/common.cpp:81`): the categories before the last
    /// `-debug=0` or `-debug=none` are disregarded.
    pub fn set_from_args(&mut self, args: &ArgsManager) -> Result<usize, ArgsError> {
        let mut deprecated = 0usize;
        let mut count = |name: &[u8]| {
            deprecated = deprecated.saturating_add(usize::from(name == DEPRECATED_CATEGORY));
        };
        let categories = args.get_args("-debug")?;
        let from = categories
            .iter()
            .rposition(|cat| cat == b"0" || cat == b"none")
            .map_or(0, |last| last.saturating_add(1));
        for cat in categories.get(from..).unwrap_or_default() {
            count(cat);
            match category_bits(cat) {
                Some(bits) => self.enabled |= bits,
                None => {
                    return Err(unsupported(&[
                        b"Unsupported logging category -debug=",
                        cat,
                        b".",
                    ]));
                }
            }
        }
        // Now remove the logging categories which were explicitly excluded
        for cat in args.get_args("-debugexclude")? {
            count(&cat);
            match category_bits(&cat) {
                Some(bits) => self.enabled &= !bits,
                None => {
                    return Err(unsupported(&[
                        b"Unsupported logging category -debugexclude=",
                        &cat,
                        b".",
                    ]));
                }
            }
        }
        Ok(deprecated)
    }

    /// Checks every `-loglevel` value: a global level, or `<category>:<level>`. The errors are Core's. Returns how
    /// often [`DEPRECATED_CATEGORY_TEXT`] is to be logged.
    ///
    /// Port of `SetLoggingLevel` (`core:src/init/common.cpp:62`) with `SetLogLevel` and
    /// `SetCategoryLogLevel` (`core:src/logging.cpp:598`, `:606`): `info`, `debug` and `trace` may be set.
    pub fn check_log_levels(args: &ArgsManager) -> Result<usize, ArgsError> {
        let mut deprecated = 0usize;
        let settable = |level: &[u8]| matches!(level, b"info" | b"debug" | b"trace");
        for level_str in args.get_args("-loglevel")? {
            // `level_str.find_first_of(':', 3)`: a colon at the fourth byte or later
            let has_category = level_str.iter().skip(3).any(|&b| b == b':');
            if !has_category {
                // user passed a global log level, i.e. -loglevel=<level>
                if !settable(&level_str) {
                    return Err(unsupported(&[
                        b"Unsupported global logging level -loglevel=",
                        &level_str,
                        b". Valid values: ",
                        LOG_LEVELS.as_bytes(),
                        b".",
                    ]));
                }
                continue;
            }
            // user passed a category-specific log level, i.e. -loglevel=<category>:<level>
            let toks: Vec<&[u8]> = level_str.split(|&b| b == b':').collect();
            let valid = match toks.as_slice() {
                [category, level] => {
                    let named = usize::from(*category == DEPRECATED_CATEGORY);
                    deprecated = deprecated.saturating_add(named);
                    category_bits(category).is_some() && settable(level)
                }
                _ => false,
            };
            if !valid {
                return Err(unsupported(&[
                    b"Unsupported category-specific logging level -loglevel=",
                    &level_str,
                    b". Expected -loglevel=<category>:<loglevel>. Valid categories: ",
                    LOG_CATEGORIES.join(", ").as_bytes(),
                    b". Valid loglevels: ",
                    LOG_LEVELS.as_bytes(),
                    b".",
                ]));
            }
        }
        Ok(deprecated)
    }
}

/// `DEFAULT_MAX_LOG_BUFFER` (`core:src/logging.h:65`): how much is kept before the log is opened.
const MAX_BUFFERED_BYTES: usize = 1_000_000;

/// The launcher's logger: a buffer until [`Logger::start`], then `debug.log` and the console.
#[derive(Debug, Default)]
pub struct Logger {
    config: Option<LogConfig>,
    buffered: VecDeque<Entry>,
    buffered_bytes: usize,
    discarded: usize,
    file: Option<File>,
    started: bool,
    /// `m_reopen_file` (`core:src/logging.h:178`): set on SIGHUP, acted on by the next line.
    reopen: bool,
    /// Whether the shutdown has begun, after which Core's main thread has another name.
    shutting_down: bool,
}

impl Logger {
    /// What Core calls the thread that logs now: `init`, and `shutoff` once `Shutdown` has logged its first line
    /// (`core:src/bitcoind.cpp:277`, `core:src/init.cpp:314-321`).
    pub(crate) fn thread(&self) -> &'static str {
        if self.shutting_down {
            "shutoff"
        } else {
            "init"
        }
    }

    /// The lines from here on are those of the shutdown.
    pub(crate) fn shutdown_begins(&mut self) {
        self.shutting_down = true;
    }

    /// Logs one line: kept while the log is not open, written at once after.
    ///
    /// Port of `LogPrint_` (`core:src/logging.cpp:442`).
    pub(crate) fn log(&mut self, console: &Console, entry: Entry) {
        if self.started {
            self.write(console, &entry);
            return;
        }
        self.buffered_bytes = self.buffered_bytes.saturating_add(Self::cost(&entry));
        self.buffered.push_back(entry);
        while self.buffered_bytes > MAX_BUFFERED_BYTES {
            let Some(dropped) = self.buffered.pop_front() else {
                self.buffered_bytes = 0;
                break;
            };
            self.buffered_bytes = self.buffered_bytes.saturating_sub(Self::cost(&dropped));
            self.discarded = self.discarded.saturating_add(1);
        }
    }

    /// What a waiting line counts for against the buffer's limit (`MemUsage`, `core:src/logging.cpp:378`).
    fn cost(entry: &Entry) -> usize {
        entry.message.len().saturating_add(64)
    }

    /// How many lines are waiting for the log to open.
    pub(crate) fn buffered_len(&self) -> usize {
        self.buffered.len()
    }

    /// The texts of the waiting lines.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> Vec<String> {
        let text = |entry: &Entry| String::from_utf8_lossy(&entry.message).into_owned();
        self.buffered.iter().map(text).collect()
    }

    /// Forgets the waiting lines from position `len` on.
    pub(crate) fn truncate_buffer(&mut self, len: usize) {
        self.buffered.truncate(len);
        self.buffered_bytes = self.buffered.iter().map(Self::cost).sum();
    }

    /// Logs a line of a child process (LA-214). Children run only once the log is open, so nothing is
    /// kept for later here.
    pub(crate) fn log_child(
        &mut self,
        console: &Console,
        time: Timestamp,
        loc: SourceLoc,
        line: &ChildLine<'_>,
    ) {
        if let Some(config) = &self.config {
            let line = format_child_line(config, time, loc, line);
            self.write_line(console, &line);
        }
    }

    fn write(&mut self, console: &Console, entry: &Entry) {
        if let Some(config) = &self.config {
            let line = format_entry(config, entry);
            self.write_line(console, &line);
        }
    }

    /// Writes `line` as it is, with a line feed after it, where a formatted line goes: a line of the node's own log,
    /// which has the node's time and level already, as conformance mode copies it (`Hooks::copies_node_log`). Nothing
    /// is kept while the log is not open.
    pub(crate) fn write_raw(&mut self, console: &Console, line: &[u8]) {
        let mut line = line.to_vec();
        line.push(b'\n');
        self.write_line(console, &line);
    }

    /// Writes one formatted line to the console and to the file, as the options say.
    fn write_line(&mut self, console: &Console, line: &[u8]) {
        let Some(config) = &self.config else {
            return;
        };
        if config.print_to_console {
            console.stdout(line);
        }
        if let Some(file) = &mut self.file {
            // reopen the log file, if requested (core:src/logging.cpp:506): on a failure the old one stays
            if self.reopen {
                self.reopen = false;
                let reopened = OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(&config.file_path);
                if let Ok(reopened) = reopened {
                    *file = reopened;
                }
            }
            let _ = file.write_all(&console.secrets.scrub(line));
        }
    }

    /// Asks for the log file to be opened anew, by its name, when the next line is written: what Core's
    /// SIGHUP handler does (`HandleSIGHUP`, `core:src/init.cpp:450`; LA-006).
    pub(crate) fn request_reopen(&mut self) {
        self.reopen = true;
    }

    /// Opens the log with `config` and writes the lines kept so far. With `shrink` the file is cut down
    /// first. An error means the file could not be opened: `Could not open debug log file %s`.
    ///
    /// Port of `init::StartLogging` as far as the file goes and of `Logger::StartLogging`
    /// (`core:src/init/common.cpp:109`, `core:src/logging.cpp:54`): the file is opened for appending and
    /// five newlines set this run apart from the last.
    pub(crate) fn start(
        &mut self,
        console: &Console,
        config: LogConfig,
        shrink: bool,
        now: Timestamp,
    ) -> std::io::Result<()> {
        let mut shrink_warning = None;
        let thread = self.thread();
        if config.print_to_file {
            if shrink {
                shrink_warning = shrink_debug_file(&config.file_path);
            }
            let mut file = OpenOptions::new()
                .append(true)
                .create(true)
                .open(&config.file_path)?;
            let _ = file.write_all(b"\n\n\n\n\n");
            self.file = Some(file);
        }
        self.config = Some(config);
        self.started = true;
        let note = |level, message: String| Entry {
            time: now,
            level,
            thread,
            loc: here!(),
            message: message.into_bytes(),
        };
        if self.discarded > 0 {
            let lines = self.discarded;
            let message = format!("Early logging buffer overflowed, {lines} log lines discarded.");
            self.write(console, &note(Level::Info, message));
        }
        for entry in std::mem::take(&mut self.buffered) {
            self.write(console, &entry);
        }
        if let Some(warning) = shrink_warning {
            self.write(console, &note(Level::Warning, warning.to_owned()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::options::{find_option, register_options};

    fn config() -> LogConfig {
        LogConfig {
            print_to_file: true,
            file_path: PathBuf::from("/nowhere/debug.log"),
            print_to_console: false,
            timestamps: true,
            time_micros: false,
            thread_names: false,
            source_locations: false,
            always_level: false,
        }
    }

    fn entry(level: Level, message: &[u8]) -> Entry {
        Entry {
            // 2026-11-30T12:34:56Z
            time: Timestamp {
                secs: 1_796_042_096,
                micros: 7_089,
            },
            level,
            thread: "init",
            loc: SourceLoc {
                file: "crates/x/src/start.rs",
                line: 42,
                func: "start",
            },
            message: message.to_vec(),
        }
    }

    fn formatted(config: &LogConfig, level: Level, message: &[u8]) -> String {
        String::from_utf8(format_entry(config, &entry(level, message))).unwrap()
    }

    /// `Logger::Format` (`core:src/logging.cpp:416`) under each option that changes the line.
    #[test]
    fn lines_have_cores_format() {
        let mut c = config();
        assert_eq!(
            formatted(&c, Level::Info, b"hello"),
            "2026-11-30T12:34:56Z hello\n"
        );
        assert_eq!(
            formatted(&c, Level::Warning, b"w\n"),
            "2026-11-30T12:34:56Z [warning] w\n"
        );
        assert_eq!(
            formatted(&c, Level::Error, b"e"),
            "2026-11-30T12:34:56Z [error] e\n"
        );
        c.time_micros = true;
        assert_eq!(
            formatted(&c, Level::Info, b"m"),
            "2026-11-30T12:34:56.007089Z m\n"
        );
        c.thread_names = true;
        c.source_locations = true;
        c.always_level = true;
        assert_eq!(
            formatted(&c, Level::Info, b"all"),
            "2026-11-30T12:34:56.007089Z [init] [crates/x/src/start.rs:42] [start] [all:info] all\n"
        );
        assert_eq!(
            formatted(&c, Level::Warning, b"all"),
            "2026-11-30T12:34:56.007089Z [init] [crates/x/src/start.rs:42] [start] [all:warning] all\n"
        );
        c = config();
        c.timestamps = false;
        // LogEscapeMessage (core:src/logging.cpp:338): control characters but the newline, and DEL.
        assert_eq!(
            format_entry(&c, &entry(Level::Info, b"a\tb\x1b[0m\x7f\nc\xff")),
            b"a\\x09b\\x1b[0m\\x7f\nc\xff\n"
        );
    }

    #[test]
    fn the_source_location_names_the_enclosing_function() {
        let loc = here!();
        assert_eq!(loc.func, "the_source_location_names_the_enclosing_function");
        assert!(loc.file.ends_with("log.rs"));
        let make = || here!();
        let in_closure = make();
        assert_eq!(
            in_closure.func,
            "the_source_location_names_the_enclosing_function"
        );
        assert_eq!(
            enclosing_function("a::b::<impl a::T<H>>::run::marker"),
            "run"
        );
    }

    /// The category list is the one the release binary prints in the help of `-debug`
    /// (`LogCategoriesString`, `core:src/init/common.cpp:33`).
    #[test]
    fn the_categories_are_the_ones_cores_help_lists() {
        let help = find_option("-debug").unwrap().help;
        let listed = format!(
            "Other valid values for <category> are: {}. ",
            LOG_CATEGORIES.join(", ")
        );
        assert!(help.contains(&listed), "{help}");
        let help = find_option("-loglevel").unwrap().help;
        assert!(help.contains(&format!(
            "<category> can be: {}.",
            LOG_CATEGORIES.join(", ")
        )));
        assert!(help.contains(&format!("Possible values are {LOG_LEVELS} (default=debug)")));
    }

    fn parsed(argv: &[&str]) -> ArgsManager {
        let mut args = ArgsManager::new();
        register_options(&mut args).unwrap();
        let mut full = vec!["bitcoind"];
        full.extend_from_slice(argv);
        args.parse_parameters(&full).unwrap();
        args
    }

    fn categories(argv: &[&str]) -> Result<Categories, String> {
        let mut categories = Categories::default();
        categories
            .set_from_args(&parsed(argv))
            .map_err(|e| e.to_string())?;
        Ok(categories)
    }

    /// `core:test/functional/feature_logging.py:76-84` and `:103-115`.
    #[test]
    fn debug_categories_are_checked_as_core_checks_them() {
        assert!(categories(&[]).unwrap().none_enabled());
        assert_eq!(categories(&["-debug"]).unwrap().enabled, ALL_CATEGORIES);
        assert_eq!(
            categories(&["-debug=1", "-debugexclude=all"])
                .unwrap()
                .enabled,
            0
        );
        assert!(
            !categories(&["-debug=net", "-debug=libevent"])
                .unwrap()
                .none_enabled()
        );
        assert_eq!(
            categories(&["-debug=abc"]).unwrap_err(),
            "Unsupported logging category -debug=abc."
        );
        assert_eq!(
            categories(&["-debugexclude=abc"]).unwrap_err(),
            "Unsupported logging category -debugexclude=abc."
        );
        for disable in ["-debug=0", "-debug=none", "-nodebug"] {
            let set = categories(&[
                "-debug=http",
                "-debug=abc",
                disable,
                "-debug=rpc",
                "-debug=net",
            ])
            .unwrap();
            assert_eq!(set.enabled.count_ones(), 2, "{disable}");
        }
    }

    /// `GetLogCategory` warns each time it is asked for the category (`core:src/logging.cpp:236-239`), and it is not
    /// asked for what stands before `-debug=0`.
    #[test]
    fn the_deprecated_category_is_counted_where_core_warns() {
        let count = |argv: &[&str]| Categories::default().set_from_args(&parsed(argv)).unwrap();
        assert_eq!(count(&["-debug=net"]), 0);
        assert_eq!(count(&["-debug=libevent", "-debug=net"]), 1);
        assert_eq!(count(&["-debug=libevent", "-debugexclude=libevent"]), 2);
        assert_eq!(count(&["-debug=libevent", "-debug=0"]), 0);
    }

    /// `core:test/functional/feature_logging.py:87-101`.
    #[test]
    fn log_levels_are_checked_as_core_checks_them() {
        let check =
            |argv: &[&str]| Categories::check_log_levels(&parsed(argv)).map_err(|e| e.to_string());
        assert_eq!(
            check(&[
                "-loglevel=trace",
                "-loglevel=net:info",
                "-loglevel=all:debug"
            ]),
            Ok(0)
        );
        assert_eq!(check(&["-loglevel=libevent:info"]), Ok(1));
        assert_eq!(
            check(&["-loglevel=abc"]).unwrap_err(),
            "Unsupported global logging level -loglevel=abc. Valid values: info, debug, trace."
        );
        assert_eq!(
            check(&["-loglevel=warning"]).unwrap_err(),
            "Unsupported global logging level -loglevel=warning. Valid values: info, debug, trace."
        );
        let error = check(&["-loglevel=net:abc"]).unwrap_err();
        assert!(error.starts_with("Unsupported category-specific logging level -loglevel=net:abc. Expected -loglevel=<category>:<loglevel>. Valid categories: addrman, bench, "), "{error}");
        assert!(
            error.ends_with("zmq. Valid loglevels: info, debug, trace."),
            "{error}"
        );
        assert!(
            check(&["-loglevel=net:info:abc"])
                .unwrap_err()
                .contains("-loglevel=net:info:abc.")
        );
        // A colon before the fourth byte does not make it a category level (`find_first_of(':', 3)`).
        assert!(
            check(&["-loglevel=ab:info"])
                .unwrap_err()
                .starts_with("Unsupported global logging level")
        );
    }

    /// `core:src/logging.cpp:352-376` (`GetLogPrefix`) for the lines of a child (LA-214): what the edge
    /// writes as `http debug ...` is Core's `[http] ...`.
    #[test]
    fn a_childs_line_gets_cores_prefix_for_its_category_and_level() {
        let time = Timestamp {
            secs: 1_796_042_096,
            micros: 123_456,
        };
        let loc = SourceLoc {
            file: "crates/x.rs",
            line: 7,
            func: "relay",
        };
        let formatted = |config: &LogConfig, line: &[u8]| {
            let line = ChildLine::parse("rbw-edge", line).unwrap();
            String::from_utf8(format_child_line(config, time, loc, &line)).unwrap()
        };
        let plain = config();
        for (line, expected) in [
            (
                &b"http debug Received a POST request for / from 127.0.0.1:5"[..],
                "[http] Received a POST request for / from 127.0.0.1:5",
            ),
            (
                b"rpc debug ThreadRPCServer method=stop user=__cookie__",
                "[rpc] ThreadRPCServer method=stop user=__cookie__",
            ),
            (
                b"all info Binding RPC on address ::1 port 18443",
                "Binding RPC on address ::1 port 18443",
            ),
            (
                b"all warning Binding RPC on address [::1]:1 failed: x",
                "[warning] Binding RPC on address [::1]:1 failed: x",
            ),
            (
                b"all error Unable to bind any endpoint for RPC server",
                "[error] Unable to bind any endpoint for RPC server",
            ),
            (b"http warning w", "[http:warning] w"),
            (b"http info i", "[http:info] i"),
            (b"all debug d", "[debug] d"),
            // The message is the rest of the line, spaces and all, and may be empty.
            (b"all info  two  spaces ", " two  spaces "),
            (b"all info ", ""),
        ] {
            assert_eq!(
                formatted(&plain, line),
                format!("2026-11-30T12:34:56Z {expected}\n")
            );
        }
        let always = LogConfig {
            always_level: true,
            ..config()
        };
        assert_eq!(
            formatted(&always, b"http debug m"),
            "2026-11-30T12:34:56Z [http:debug] m\n"
        );
        assert_eq!(
            formatted(&always, b"all info m"),
            "2026-11-30T12:34:56Z [all:info] m\n"
        );
        // What Core's test framework starts every node with
        // (core:test/functional/test_framework/test_node.py:143-170).
        let framework = LogConfig {
            time_micros: true,
            thread_names: true,
            source_locations: true,
            ..config()
        };
        assert_eq!(
            formatted(&framework, b"http debug m"),
            "2026-11-30T12:34:56.123456Z [rbw-edge] [crates/x.rs:7] [relay] [http] m\n"
        );
        let bare = LogConfig {
            timestamps: false,
            ..config()
        };
        // The child's own escapes pass unchanged; a raw control byte is escaped here.
        let kept = ChildLine::parse("rbw-edge", b"http debug a\\x0ab\xffc").unwrap();
        assert_eq!(
            format_child_line(&bare, time, loc, &kept),
            b"[http] a\\x0ab\xffc\n"
        );
        let raw = ChildLine::parse("rbw-edge", b"all info a\x1b[2Jb\x7f").unwrap();
        assert_eq!(
            format_child_line(&bare, time, loc, &raw),
            b"a\\x1b[2Jb\\x7f\n"
        );
    }

    /// LA-214: anything else on a child's standard error is not a log line of its own.
    #[test]
    fn a_line_that_is_not_of_the_form_is_not_parsed() {
        for bad in [
            &b""[..],
            b"http",
            b"http debug",
            b"nosuch debug m",
            b"http trace m",
            b"http Debug m",
            b" http debug m",
            b"thread 'main' panicked at src/x.rs:1:1:",
            b"\xff\xfe debug m",
        ] {
            assert_eq!(ChildLine::parse("rbw-edge", bad), None, "{bad:?}");
        }
        let line = ChildLine::parse("rbw-edge", b"rpc info m").unwrap();
        assert_eq!(
            (line.category, line.level, line.message),
            ("rpc", "info", &b"m"[..])
        );
    }

    #[test]
    fn the_enabled_categories_are_listed_in_cores_order() {
        let mut args = ArgsManager::new();
        register_options(&mut args).unwrap();
        args.parse_parameters(&[
            "bitcoind",
            "-debug=rpc",
            "-debug=http",
            "-debug=net",
            "-debugexclude=net",
        ])
        .unwrap();
        let mut categories = Categories::default();
        categories.set_from_args(&args).unwrap();
        assert_eq!(categories.enabled().collect::<Vec<_>>(), ["http", "rpc"]);
        assert_eq!(Categories::default().enabled().count(), 0);
    }
}
