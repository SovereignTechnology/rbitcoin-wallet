//! The edge's log: one line per message on standard error. The line format is in the crate docs
//! ("The log lines on standard error"); it is the contract with the launcher, which copies the lines
//! into `debug.log`.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use rbw_ipc::LogCategory;

/// A logging category of Core's the edge has lines for (`BCLog::LogFlags`,
/// `core:src/logging/categories.h:19`, `:23`), under the name `-debug=` takes
/// (`core:src/logging.cpp:183`, `:187`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// `http`: Core's `BCLog::HTTP`, the lines of `core:src/httpserver.cpp`.
    Http,
    /// `rpc`: Core's `BCLog::RPC`. No line of the server loop is in it; request handlers log there.
    Rpc,
}

impl Category {
    /// Core's name for the category, which is the first field of its lines.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Rpc => "rpc",
        }
    }
}

/// The category field of a line Core logs unconditionally (`LogInfo`, `LogWarning`, `LogError` use
/// `BCLog::ALL`, `core:src/util/log.h:125-127`; its name is `all`, `core:src/logging.cpp:263`).
const ALL: &str = "all";

/// Which debug categories are on, and the writer of every log line of this process.
///
/// Port of the two questions Core's log macros ask (`core:src/util/log.h:125-144`): a `LogDebug` line
/// is written only when its category is on, `LogInfo`, `LogWarning` and `LogError` always. The
/// categories arrive in `EdgeConfig::log` after the launcher applied `-debug`, `-debugexclude` and
/// `-loglevel`.
#[derive(Debug, Default)]
pub struct Log {
    http: AtomicBool,
    rpc: AtomicBool,
}

impl Log {
    /// A log with every debug category off.
    pub const fn new() -> Self {
        Self {
            http: AtomicBool::new(false),
            rpc: AtomicBool::new(false),
        }
    }

    /// Turns on the categories the launcher names; names the edge has no lines for are ignored. Both
    /// of the launcher's levels, `debug` and `trace`, turn a category's `LogDebug` lines on.
    pub fn set_categories(&self, categories: &[LogCategory]) {
        for category in categories {
            match category.name.as_str() {
                "http" => self.http.store(true, Ordering::Relaxed),
                "rpc" => self.rpc.store(true, Ordering::Relaxed),
                _ => {}
            }
        }
    }

    /// Whether `LogDebug(category, ...)` writes: Core's `LogAcceptCategory(category, Level::Debug)`
    /// (`core:src/util/log.h:143`).
    pub fn accepts(&self, category: Category) -> bool {
        match category {
            Category::Http => self.http.load(Ordering::Relaxed),
            Category::Rpc => self.rpc.load(Ordering::Relaxed),
        }
    }

    /// Core's `LogDebug(category, ...)` (`core:src/util/log.h:143`). The message is built only when the
    /// category is on. It is bytes: a request-target in it need not be UTF-8.
    pub fn debug<M: AsRef<[u8]>>(&self, category: Category, message: impl FnOnce() -> M) {
        if self.accepts(category) {
            write_line(category.name(), "debug", message().as_ref());
        }
    }

    /// Core's `LogInfo(...)` (`core:src/util/log.h:125`).
    pub fn info(&self, message: impl AsRef<[u8]>) {
        write_line(ALL, "info", message.as_ref());
    }

    /// Core's `LogWarning(...)` (`core:src/util/log.h:126`).
    pub fn warning(&self, message: impl AsRef<[u8]>) {
        write_line(ALL, "warning", message.as_ref());
    }

    /// Core's `LogError(...)` (`core:src/util/log.h:127`).
    pub fn error(&self, message: impl AsRef<[u8]>) {
        write_line(ALL, "error", message.as_ref());
    }
}

/// One line of the contract: `<category> <level> <message>\n`, the message escaped as Core's
/// `LogEscapeMessage` does it (`core:src/logging.cpp:338-349`: a byte below 32 or equal to 127 becomes
/// `\xNN`), and a line feed too, which Core keeps: here one message is one line.
pub(crate) fn format_line(category: &str, level: &str, message: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut line = Vec::with_capacity(message.len().saturating_add(16));
    line.extend_from_slice(category.as_bytes());
    line.push(b' ');
    line.extend_from_slice(level.as_bytes());
    line.push(b' ');
    for &byte in message {
        if byte >= 32 && byte != 0x7f {
            line.push(byte);
        } else {
            line.extend_from_slice(b"\\x");
            line.push(HEX[usize::from(byte >> 4)]);
            line.push(HEX[usize::from(byte & 0x0f)]);
        }
    }
    line.push(b'\n');
    line
}

/// Writes one line to standard error, whole, under the standard library's lock on it. This function
/// is the only place in the process that writes there (the panic hook comes here too). A failed write
/// is ignored: it means the launcher is gone, which the control channel reports.
pub(crate) fn write_line(category: &str, level: &str, message: &[u8]) {
    let line = format_line(category, level, message);
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(&line);
    let _ = stderr.flush();
}

/// A line for something no Core text exists for: a fault of the edge itself or of its control channel.
pub(crate) fn own_error(message: &str) {
    write_line(ALL, "error", format!("rbw-edge: {message}").as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw_ipc::LogLevel;

    #[test]
    fn a_line_is_category_level_message() {
        assert_eq!(
            format_line("http", "debug", b"Received EOF from 127.0.0.1:5 (id=0)"),
            b"http debug Received EOF from 127.0.0.1:5 (id=0)\n"
        );
        assert_eq!(format_line("all", "warning", b""), b"all warning \n");
    }

    /// `core:src/logging.cpp:338-349`, with the line feed escaped as well.
    #[test]
    fn control_bytes_are_escaped_and_high_bytes_kept() {
        assert_eq!(
            format_line("http", "debug", b"a\rb\nc\x00d\x7fe\x1f \xff\\"),
            b"http debug a\\x0db\\x0ac\\x00d\\x7fe\\x1f \xff\\\n".as_slice()
        );
        let line = format_line("all", "info", b"one\ntwo\n");
        assert_eq!(line.iter().filter(|&&c| c == b'\n').count(), 1);
    }

    #[test]
    fn only_named_categories_are_on() {
        let log = Log::new();
        assert!(!log.accepts(Category::Http));
        assert!(!log.accepts(Category::Rpc));
        log.set_categories(&[
            LogCategory {
                name: "http".into(),
                level: LogLevel::Debug,
            },
            LogCategory {
                name: "leveldb".into(),
                level: LogLevel::Trace,
            },
        ]);
        assert!(log.accepts(Category::Http));
        assert!(!log.accepts(Category::Rpc));
    }
}
