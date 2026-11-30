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
/// lines come from its one thread, which Core names `init` (`core:src/bitcoind.cpp:277`). A mock time
/// (`-mocktime`) is not shown: the launcher's clock is never mocked.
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
        line.extend_from_slice(b"[init] ");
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
    (name == b"libevent").then_some(0)
}

fn unsupported(parts: &[&[u8]]) -> ArgsError {
    ArgsError::new(parts.concat())
}

impl Categories {
    /// Whether no category is enabled, which is `-shrinkdebugfile`'s default
    /// (`DefaultShrinkDebugFile`, `core:src/logging.cpp:174`).
    pub fn none_enabled(&self) -> bool {
        self.enabled == 0
    }

    /// Applies `-debug` and `-debugexclude`. The error is Core's `Unsupported logging category %s=%s.`
    ///
    /// Port of `SetLoggingCategories` (`core:src/init/common.cpp:81`): the categories before the last
    /// `-debug=0` or `-debug=none` are disregarded.
    pub fn set_from_args(&mut self, args: &ArgsManager) -> Result<(), ArgsError> {
        let categories = args.get_args("-debug")?;
        let from = categories
            .iter()
            .rposition(|cat| cat == b"0" || cat == b"none")
            .map_or(0, |last| last.saturating_add(1));
        for cat in categories.get(from..).unwrap_or_default() {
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
        Ok(())
    }

    /// Checks every `-loglevel` value: a global level, or `<category>:<level>`. The errors are Core's.
    ///
    /// Port of `SetLoggingLevel` (`core:src/init/common.cpp:62`) with `SetLogLevel` and
    /// `SetCategoryLogLevel` (`core:src/logging.cpp:598`, `:606`): `info`, `debug` and `trace` may be set.
    pub fn check_log_levels(args: &ArgsManager) -> Result<(), ArgsError> {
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
                [category, level] => category_bits(category).is_some() && settable(level),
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
        Ok(())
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
}

impl Logger {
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

    /// Forgets the waiting lines from position `len` on.
    pub(crate) fn truncate_buffer(&mut self, len: usize) {
        self.buffered.truncate(len);
        self.buffered_bytes = self.buffered.iter().map(Self::cost).sum();
    }

    fn write(&mut self, console: &Console, entry: &Entry) {
        let Some(config) = &self.config else {
            return;
        };
        let line = format_entry(config, entry);
        if config.print_to_console {
            console.stdout(&line);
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
            let _ = file.write_all(&console.secrets.scrub(&line));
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
            Ok(())
        );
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
}
