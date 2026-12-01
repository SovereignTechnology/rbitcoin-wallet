//! The edge's log: one line per message on standard error. The line format is in the crate docs
//! ("The log lines on standard error"); it is the contract with the launcher, which copies the lines
//! into `debug.log`.

use std::sync::atomic::{AtomicBool, Ordering};

use rbw_ipc::LogCategory;
use rbw_ipc::child::{self, CATEGORY_ALL, write_log_line};

/// The name this process's own lines carry.
pub(crate) const PROGRAM: &str = "rbw-edge";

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
            write_log_line(category.name(), "debug", message().as_ref());
        }
    }

    /// Core's `LogInfo(...)` (`core:src/util/log.h:125`).
    pub fn info(&self, message: impl AsRef<[u8]>) {
        write_log_line(CATEGORY_ALL, "info", message.as_ref());
    }

    /// Core's `LogWarning(...)` (`core:src/util/log.h:126`).
    pub fn warning(&self, message: impl AsRef<[u8]>) {
        write_log_line(CATEGORY_ALL, "warning", message.as_ref());
    }

    /// Core's `LogError(...)` (`core:src/util/log.h:127`).
    pub fn error(&self, message: impl AsRef<[u8]>) {
        write_log_line(CATEGORY_ALL, "error", message.as_ref());
    }
}

/// A line for something no Core text exists for: a fault of the edge itself or of its control channel.
pub(crate) fn own_error(message: &str) {
    child::own_error(PROGRAM, message);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw_ipc::LogLevel;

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
