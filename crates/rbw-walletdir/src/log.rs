//! Log lines. The library has no log of its own: every line goes to the caller.

use std::fmt;
use std::sync::Arc;

/// How a line is logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// `LogInfo`, and `WalletLogPrintf`.
    Info,
    /// `LogWarning`.
    Warning,
}

/// One line for the log.
#[derive(Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Its level.
    pub level: Level,
    /// Its text, Core's where Core has one. A line of the load is what `WalletLogPrintf` is given: Core puts the
    /// wallet's name in front of it (`core:src/wallet/wallet.h`).
    pub text: String,
    /// The text has record data in it, because Core's has: an address, a purpose, or what a descriptor's parser said
    /// about the descriptor. `spec/06` SE-001 decides what becomes of such a line.
    pub private: bool,
}

impl fmt::Debug for LogLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogLine")
            .field("level", &self.level)
            .field(
                "text",
                if self.private {
                    &"<redacted>"
                } else {
                    &self.text
                },
            )
            .finish()
    }
}

/// Where log lines go.
#[derive(Clone)]
pub struct Log(Arc<dyn Fn(LogLine) + Send + Sync>);

impl Log {
    /// A log that hands each line to `sink`.
    pub fn new(sink: impl Fn(LogLine) + Send + Sync + 'static) -> Self {
        Self(Arc::new(sink))
    }

    /// A log that forgets every line.
    pub fn none() -> Self {
        Self::new(|_| ())
    }

    /// Logs this line.
    pub fn line(&self, line: LogLine) {
        (self.0)(line);
    }

    /// Logs a warning.
    pub fn warning(&self, text: impl Into<String>) {
        (self.0)(LogLine {
            level: Level::Warning,
            text: text.into(),
            private: false,
        });
    }

    /// Logs a line.
    pub fn info(&self, text: impl Into<String>) {
        (self.0)(LogLine {
            level: Level::Info,
            text: text.into(),
            private: false,
        });
    }

    /// Logs a line that has record data in it.
    pub fn private(&self, text: impl Into<String>) {
        (self.0)(LogLine {
            level: Level::Info,
            text: text.into(),
            private: true,
        });
    }
}

impl fmt::Debug for Log {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Log")
    }
}
