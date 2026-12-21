//! The edge's log: one line per message on standard error. The line format is in the crate docs
//! ("The log lines on standard error"); it is the contract with the launcher, which copies the lines
//! into `debug.log`.

use std::sync::atomic::{AtomicU64, Ordering};

use rbw_ipc::child::{self, CATEGORY_ALL, write_log_line};
use rbw_ipc::{LogCategory, LogLevel};

/// The name this process's own lines carry.
pub(crate) const PROGRAM: &str = "rbw-edge";

/// Core's log categories, `LOG_CATEGORIES_BY_STR` in the order of that map, which is the order of
/// `LogCategoriesList()` and the keys of `logging`'s reply (`core:src/logging.cpp:179`,
/// `core:src/logging.h:263-268`). The release build has no `lock` category. The launcher has the
/// same list (`rbw_launcher_core::LOG_CATEGORIES`); this copy is the edge's, which reads no launcher.
pub(crate) const LOG_CATEGORIES: [&str; 30] = [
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

/// `BCLog::ALL` over [`LOG_CATEGORIES`].
const ALL_CATEGORIES: u64 = (1 << LOG_CATEGORIES.len()) - 1;

/// The bit of the category `name` names, or `None` for a name Core does not know.
fn category_bit(name: &[u8]) -> Option<u64> {
    LOG_CATEGORIES
        .iter()
        .position(|category| category.as_bytes() == name)
        .and_then(|index| 1u64.checked_shl(u32::try_from(index).ok()?))
}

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

    /// The bit of [`LOG_CATEGORIES`] this category stands for, `BCLog::HTTP` and `BCLog::RPC`.
    fn bit(self) -> u64 {
        category_bit(self.name().as_bytes()).unwrap_or(0)
    }
}

/// Which debug categories are on, and the writer of every log line of this process.
///
/// Port of Core's `m_categories` (`core:src/logging.h:153`) and of the two questions its log macros
/// ask (`core:src/util/log.h:125-144`): a `LogDebug` line is written only when its category is on and
/// its level is not `info`, `LogInfo`, `LogWarning` and `LogError` always. The categories arrive in
/// `EdgeConfig::log` after the launcher applied `-debug`, `-debugexclude` and `-loglevel`; `logging`
/// changes them while the edge runs, which is Core's `EnableCategory` and `DisableCategory`
/// (`core:src/logging.cpp:128-154`), and no level.
#[derive(Debug, Default)]
pub struct Log {
    /// `m_categories`: one bit per entry of [`LOG_CATEGORIES`].
    categories: AtomicU64,
    /// The categories the launcher named at level `info`, one bit each: on or off, they write no
    /// `LogDebug` line (`core:src/logging.cpp:161-172`).
    quiet: AtomicU64,
}

impl Log {
    /// A log with every debug category off.
    pub const fn new() -> Self {
        Self {
            categories: AtomicU64::new(0),
            quiet: AtomicU64::new(0),
        }
    }

    /// Turns on exactly the categories the launcher names; names the edge has no lines for are
    /// ignored. A category at `info` is on, as `logging` says, and writes no `LogDebug` line; both
    /// other levels, `debug` and `trace`, turn its `LogDebug` lines on.
    pub fn set_categories(&self, categories: &[LogCategory]) {
        let (mut bits, mut quiet) = (0, 0);
        for category in categories {
            if let Some(bit) = category_bit(category.name.as_bytes()) {
                bits |= bit;
                if category.level == LogLevel::Info {
                    quiet |= bit;
                }
            }
        }
        self.quiet.store(quiet, Ordering::Relaxed);
        self.categories.store(bits, Ordering::Relaxed);
    }

    /// Port of `EnableCategory` and `GetLogCategory` (`core:src/logging.cpp:133-140`, `:227-241`):
    /// an empty name, `1` and `all` are every category; `libevent` is the deprecated one, which
    /// warns and changes nothing; an unknown name changes nothing and is `false`.
    pub fn enable(&self, name: &[u8]) -> bool {
        match name {
            b"" | b"1" | b"all" => {
                self.categories.store(ALL_CATEGORIES, Ordering::Relaxed);
                true
            }
            b"libevent" => {
                self.warning(
                    "The logging category `libevent` is deprecated, does nothing, and will be removed in a future version",
                );
                true
            }
            _ => match category_bit(name) {
                Some(bit) => {
                    self.categories.fetch_or(bit, Ordering::Relaxed);
                    true
                }
                None => false,
            },
        }
    }

    /// Port of `DisableCategory` and `GetLogCategory` (`core:src/logging.cpp:147-154`, `:227-241`).
    pub fn disable(&self, name: &[u8]) -> bool {
        match name {
            b"" | b"1" | b"all" => {
                self.categories.store(0, Ordering::Relaxed);
                true
            }
            b"libevent" => {
                self.warning(
                    "The logging category `libevent` is deprecated, does nothing, and will be removed in a future version",
                );
                true
            }
            _ => match category_bit(name) {
                Some(bit) => {
                    self.categories.fetch_and(!bit, Ordering::Relaxed);
                    true
                }
                None => false,
            },
        }
    }

    /// Every category of [`LOG_CATEGORIES`] with its state, in that order: Core's `LogCategoriesList`
    /// (`core:src/logging.cpp:287-295`), which the reply of `logging` is built from.
    pub fn categories(&self) -> impl Iterator<Item = (&'static str, bool)> + '_ {
        let bits = self.categories.load(Ordering::Relaxed);
        LOG_CATEGORIES.iter().enumerate().map(move |(index, name)| {
            let on = index
                .try_into()
                .ok()
                .and_then(|shift| 1u64.checked_shl(shift))
                .is_some_and(|bit| bits & bit != 0);
            (*name, on)
        })
    }

    /// Whether `LogDebug(category, ...)` writes: Core's `ShouldDebugLog(category)`, which is
    /// `WillLogCategoryLevel(category, Level::Debug)` (`core:src/util/log.h:143`;
    /// `core:src/logging.cpp:161-172`, `:620-623`).
    pub fn accepts(&self, category: Category) -> bool {
        let on = self.categories.load(Ordering::Relaxed) & !self.quiet.load(Ordering::Relaxed);
        on & category.bit() != 0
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
