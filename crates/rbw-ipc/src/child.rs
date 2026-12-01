//! What every child of the launcher does in the same way: it finds its control channel, and it writes its
//! log to standard error as lines the launcher copies into `debug.log`.
//!
//! One line is `<category> <level> <message>\n` (`spec/07-launcher.md` LA-007). `category` is Core's name
//! of a logging category, `all` for a line Core logs unconditionally; `level` is `debug`, `info`,
//! `warning` or `error`.

use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::panic;

/// The category field of a line Core logs unconditionally (`LogInfo`, `LogWarning`, `LogError` use
/// `BCLog::ALL`, `core:src/util/log.h:125-127`; its name is `all`, `core:src/logging.cpp:263`).
pub const CATEGORY_ALL: &str = "all";

/// The control channel: standard input as a socket (`docs/m0-plan.md` D22, `spec/06-security.md`
/// SE-016), duplicated with safe standard-library calls.
pub fn control_channel() -> io::Result<UnixStream> {
    Ok(UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?))
}

/// The bytes of one log line, the message escaped as Core's `LogEscapeMessage` does it
/// (`core:src/logging.cpp:338-349`: a byte below 32 or equal to 127 becomes `\xNN`), and a line feed too,
/// which Core keeps: here one message is one line.
pub fn format_log_line(category: &str, level: &str, message: &[u8]) -> Vec<u8> {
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

/// Writes one line to standard error, whole, under the standard library's lock on it. A child writes
/// there through this function and nothing else (its panic hook comes here too). A failed write is
/// ignored: it means the launcher is gone, which the control channel reports.
pub fn write_log_line(category: &str, level: &str, message: &[u8]) {
    let line = format_log_line(category, level, message);
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(&line);
    let _ = stderr.flush();
}

/// A line for something no Core text exists for: a fault of `program` itself or of its control channel.
pub fn own_error(program: &str, message: &str) {
    write_log_line(
        CATEGORY_ALL,
        "error",
        format!("{program}: {message}").as_bytes(),
    );
}

/// Reports a panic as one line of the log, in place of the standard library's report. The panic's message
/// is printed only when it is a string constant: a formatted one could hold bytes of a request.
pub fn install_panic_hook(program: &'static str) {
    panic::set_hook(Box::new(move |info| {
        let place = info.location().map_or_else(
            || "an unknown place".to_owned(),
            |location| format!("{}:{}", location.file(), location.line()),
        );
        let what = info
            .payload()
            .downcast_ref::<&'static str>()
            .copied()
            .unwrap_or("message withheld");
        own_error(program, &format!("panic at {place}: {what}"));
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_category_level_message() {
        assert_eq!(
            format_log_line("http", "debug", b"Received EOF from 127.0.0.1:5 (id=0)"),
            b"http debug Received EOF from 127.0.0.1:5 (id=0)\n"
        );
        assert_eq!(format_log_line("all", "warning", b""), b"all warning \n");
    }

    /// `core:src/logging.cpp:338-349`, with the line feed escaped as well.
    #[test]
    fn control_bytes_are_escaped_and_high_bytes_kept() {
        assert_eq!(
            format_log_line("http", "debug", b"a\rb\nc\x00d\x7fe\x1f \xff\\"),
            b"http debug a\\x0db\\x0ac\\x00d\\x7fe\\x1f \xff\\\n".as_slice()
        );
        let line = format_log_line("all", "info", b"one\ntwo\n");
        assert_eq!(line.iter().filter(|&&c| c == b'\n').count(), 1);
    }
}
