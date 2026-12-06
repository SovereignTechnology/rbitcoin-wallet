//! The process's log: lines on standard error as the launcher reads them (`spec/07-launcher.md` LA-214),
//! `<category> <level> <message>`.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

/// How many lines this process has written: a reply waits until the launcher has those in `debug.log`
/// (`Launcher::sync_log`).
static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// How many lines have been written so far.
pub fn lines_written() -> u64 {
    WRITTEN.load(Ordering::SeqCst)
}

/// The level of a line, as Core names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// `LogDebug`: the caller has looked whether its category is on.
    Debug,
    /// `LogInfo`.
    Info,
    /// `LogWarning`.
    Warning,
    /// `LogError`.
    Error,
}

/// Writes one line. `category` is Core's name of it, `all` for a line without one.
pub fn log_line(category: &str, level: Level, message: &str) {
    log_line_bytes(category, level, message.as_bytes());
}

/// [`log_line`] of bytes: a wallet's name is in Core's lines, and is bytes.
pub fn log_line_bytes(category: &str, level: Level, message: &[u8]) {
    let level = level_name(level);
    let mut line = Vec::with_capacity(message.len().saturating_add(32));
    line.extend_from_slice(category.as_bytes());
    line.push(b' ');
    line.extend_from_slice(level.as_bytes());
    line.push(b' ');
    // A line ends where its text does (`core:src/logging.cpp`, `Logger::Format`).
    escape_into(&mut line, message.strip_suffix(b"\n").unwrap_or(message));
    line.push(b'\n');
    // Nothing to do about a log that cannot be written.
    let _ = std::io::stderr().lock().write_all(&line);
    WRITTEN.fetch_add(1, Ordering::SeqCst);
}

fn level_name(level: Level) -> &'static str {
    match level {
        Level::Debug => "debug",
        Level::Info => "info",
        Level::Warning => "warning",
        Level::Error => "error",
    }
}

/// `LogEscapeMessage` (`core:src/logging.cpp:364-375`), and the line feed too: a line is one line here. The launcher
/// writes it into `debug.log` as it is.
fn escape_into(line: &mut Vec<u8>, message: &[u8]) {
    for &byte in message {
        if byte >= 32 && byte != 0x7f {
            line.push(byte);
        } else {
            line.extend_from_slice(format!("\\x{byte:02x}").as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_bytes_are_written_out() {
        let mut line = Vec::new();
        escape_into(&mut line, b"[a\nb\x00\x7f\xff] \xc3\xa9\\x");
        assert_eq!(line, b"[a\\x0ab\\x00\\x7f\xff] \xc3\xa9\\x");
    }
}
