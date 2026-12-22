//! The edge's log: one line per message on standard error. The line format is in the crate docs
//! ("The log lines on standard error"); it is the contract with the launcher, which copies the lines
//! into `debug.log`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use rbw_ipc::child::{self, CATEGORY_ALL, write_log_line};
use rbw_ipc::{LogCategory, LogLevel, Message};

use crate::Control;
use crate::pool::lock;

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
    /// How many lines were written.
    written: AtomicU64,
    /// What a reply waits for, once the launcher answers questions.
    sync: OnceLock<LogSync>,
}

/// How long a reply waits for the launcher to have written the lines before it. The launcher answers in one turn of
/// its loop; one that takes longer is busy or in trouble, and the log is no reason to hold a client.
const SYNC_AT_MOST: Duration = Duration::from_secs(1);

/// The question whether the launcher has written our lines into `debug.log` (`spec/07-launcher.md` LA-214). There is
/// one at a time (`spec/06-security.md` SE-024).
struct LogSync {
    control: Control,
    state: Mutex<SyncState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct SyncState {
    /// How many of our lines are known to be in `debug.log`.
    logged: u64,
    /// The number of the last question.
    seq: u64,
    /// How many lines the question that has no answer yet is about.
    open: Option<u64>,
    /// Somebody waited [`SYNC_AT_MOST`] for that answer: nobody else waits for it.
    late: bool,
    /// No answer comes any more.
    over: bool,
}

impl std::fmt::Debug for LogSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogSync")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl LogSync {
    /// Waits until the launcher has written the first `lines` lines, for `at_most`. `written` is how many there are
    /// when a question is asked.
    fn wait(&self, lines: u64, written: &AtomicU64, at_most: Duration) {
        let deadline = Instant::now() + at_most;
        let mut state = lock(&self.state);
        while !state.over && state.logged < lines {
            if state.open.is_none() {
                state.seq = state.seq.wrapping_add(1);
                state.open = Some(written.load(Ordering::SeqCst));
                let seq = state.seq;
                // With the lock held, so that the questions go out in the order of their numbers. There is room for
                // it in the channel: the last one was answered.
                if self.control.send(&Message::LogSync { seq }).is_err() {
                    state.over = true;
                    self.changed.notify_all();
                    return;
                }
            } else if state.late {
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                state.late = true;
                return;
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn answered(&self, seq: u64) {
        let mut state = lock(&self.state);
        if state.seq != seq {
            return;
        }
        if let Some(lines) = state.open.take() {
            state.logged = state.logged.max(lines);
            state.late = false;
            self.changed.notify_all();
        }
    }

    fn end(&self) {
        lock(&self.state).over = true;
        self.changed.notify_all();
    }
}

impl Log {
    /// A log with every debug category off.
    pub const fn new() -> Self {
        Self {
            categories: AtomicU64::new(0),
            quiet: AtomicU64::new(0),
            written: AtomicU64::new(0),
            sync: OnceLock::new(),
        }
    }

    /// From here on the launcher answers `log_sync`, and [`Self::before_reply`] asks it.
    pub(crate) fn sync_with(&self, control: Control) {
        let _ = self.sync.set(LogSync {
            control,
            state: Mutex::default(),
            changed: Condvar::new(),
        });
    }

    /// The launcher's `log_synced`.
    pub(crate) fn synced(&self, seq: u64) {
        if let Some(sync) = self.sync.get() {
            sync.answered(seq);
        }
    }

    /// Nobody reads the launcher's answers any more: nobody waits for one.
    pub(crate) fn end_sync(&self) {
        if let Some(sync) = self.sync.get() {
            sync.end();
        }
    }

    /// Waits until every line written before now is in `debug.log`, as Core's are before its reply: a client may read
    /// the file as soon as it has the reply. Nothing is asked when no line was written since the last answer.
    pub(crate) fn before_reply(&self) {
        if let Some(sync) = self.sync.get() {
            let lines = self.written.load(Ordering::SeqCst);
            sync.wait(lines, &self.written, SYNC_AT_MOST);
        }
    }

    /// Every line goes through here, and is counted once it is written.
    fn write(&self, category: &str, level: &str, message: &[u8]) {
        write_log_line(category, level, message);
        self.written.fetch_add(1, Ordering::SeqCst);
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
            self.write(category.name(), "debug", message().as_ref());
        }
    }

    /// Core's `LogInfo(...)` (`core:src/util/log.h:125`).
    pub fn info(&self, message: impl AsRef<[u8]>) {
        self.write(CATEGORY_ALL, "info", message.as_ref());
    }

    /// Core's `LogWarning(...)` (`core:src/util/log.h:126`).
    pub fn warning(&self, message: impl AsRef<[u8]>) {
        self.write(CATEGORY_ALL, "warning", message.as_ref());
    }

    /// Core's `LogError(...)` (`core:src/util/log.h:127`).
    pub fn error(&self, message: impl AsRef<[u8]>) {
        self.write(CATEGORY_ALL, "error", message.as_ref());
    }
}

/// A line for something no Core text exists for: a fault of the edge itself or of its control channel.
pub(crate) fn own_error(message: &str) {
    child::own_error(PROGRAM, message);
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::thread;

    use rbw_ipc::{CHILD_FRAME_LIMIT, MessageReader};

    use super::*;

    const PATIENCE: Duration = Duration::from_secs(30);

    /// A log whose questions come out of the reader, and `lines` lines that were written.
    fn synced_log(lines: u64) -> (Arc<Log>, MessageReader) {
        let (ours, launchers) = UnixStream::pair().unwrap();
        let log = Arc::new(Log::new());
        log.sync_with(Control::new(ours));
        log.written.store(lines, Ordering::SeqCst);
        (log, MessageReader::new(launchers, CHILD_FRAME_LIMIT))
    }

    fn question(reader: &mut MessageReader) -> u64 {
        match reader.read_message(Some(PATIENCE)) {
            Ok(Message::LogSync { seq }) => seq,
            other => panic!("no log_sync: {other:?}"),
        }
    }

    fn silent(reader: &mut MessageReader) -> bool {
        matches!(
            reader.read_message(Some(Duration::from_millis(50))),
            Err(rbw_ipc::RecvError::TimedOut)
        )
    }

    #[test]
    fn a_reply_waits_until_its_lines_are_logged() {
        let (log, mut reader) = synced_log(3);
        let reply = |log: &Arc<Log>| {
            let log = Arc::clone(log);
            thread::spawn(move || {
                let sync = log.sync.get().unwrap();
                sync.wait(log.written.load(Ordering::SeqCst), &log.written, PATIENCE);
            })
        };
        let first = reply(&log);
        let seq = question(&mut reader);
        // A line that came after the question is not covered by its answer, and there is no second question before it.
        log.written.store(4, Ordering::SeqCst);
        let second = reply(&log);
        assert!(silent(&mut reader));
        assert!(!first.is_finished());
        // The answer to another question is none.
        log.synced(seq.wrapping_add(1));
        assert!(silent(&mut reader));
        assert!(!first.is_finished());
        log.synced(seq);
        first.join().unwrap();
        let next = question(&mut reader);
        assert_ne!(next, seq);
        assert!(!second.is_finished());
        log.synced(next);
        second.join().unwrap();
        // Nothing was written since: nothing is asked.
        log.before_reply();
        assert!(silent(&mut reader));
    }

    #[test]
    fn a_launcher_that_does_not_answer_holds_one_reply_and_not_for_long() {
        let (log, mut reader) = synced_log(1);
        let sync = log.sync.get().unwrap();
        sync.wait(1, &log.written, Duration::from_millis(20));
        let seq = question(&mut reader);
        // The next ones do not wait at all: they would for longer than the test may take.
        log.written.store(2, Ordering::SeqCst);
        sync.wait(2, &log.written, Duration::from_secs(3600));
        assert!(silent(&mut reader));
        // Once the answer is there, they do again.
        log.synced(seq);
        sync.wait(2, &log.written, Duration::from_millis(20));
        assert_ne!(question(&mut reader), seq);
    }

    #[test]
    fn nobody_waits_when_no_answer_can_come() {
        let (log, mut reader) = synced_log(1);
        let waiting = {
            let log = Arc::clone(&log);
            thread::spawn(move || {
                let sync = log.sync.get().unwrap();
                sync.wait(1, &log.written, Duration::from_secs(3600));
            })
        };
        question(&mut reader);
        log.end_sync();
        waiting.join().unwrap();
        log.before_reply();
        // The launcher is gone.
        let (log, reader) = synced_log(1);
        drop(reader);
        let sync = log.sync.get().unwrap();
        sync.wait(1, &log.written, Duration::from_secs(3600));
        // Before the launcher takes questions there are none.
        Log::new().before_reply();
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
