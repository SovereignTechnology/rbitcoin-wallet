//! Core's `util::LineReader`, the line scanner under its HTTP parser.

use std::error::Error;
use std::fmt;

/// A line ran past the reader's limit before its `\n`. Core throws
/// `std::runtime_error("max_line_length exceeded by LineReader")` (`core:src/util/string.cpp:60`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineTooLong;

impl fmt::Display for LineTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("max_line_length exceeded by LineReader")
    }
}

impl Error for LineTooLong {}

/// The buffer holds fewer bytes than were asked for. Core throws
/// `std::runtime_error("Not enough data in buffer")` (`core:src/util/string.cpp:74`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotEnoughData;

impl fmt::Display for NotEnoughData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Not enough data in buffer")
    }
}

impl Error for NotEnoughData {}

/// Reads lines and counted runs of bytes from a buffer, with a cap on the length of a line.
///
/// Port of `util::LineReader` (`core:src/util/string.h:269`, `core:src/util/string.cpp:32`). Core's two
/// exceptions are the two error types; a failed read of either kind leaves the position where it was.
#[derive(Debug, Clone)]
pub struct LineReader<'a> {
    /// Core's `m_str`.
    buf: &'a [u8],
    /// Core's `m_max_line_length`.
    max_line_length: usize,
    /// Core's `m_it`, as an offset into `buf`. Never beyond its end.
    pos: usize,
}

impl<'a> LineReader<'a> {
    /// A reader at the start of `buf` that refuses lines longer than `max_line_length` bytes. The line
    /// terminator does not count towards the limit; a `\r` in front of it does.
    pub const fn new(buf: &'a [u8], max_line_length: usize) -> Self {
        Self {
            buf,
            max_line_length,
            pos: 0,
        }
    }

    /// Returns the bytes up to the next `\n` and moves past it. The `\n` is not part of the line, nor is one
    /// `\r` directly in front of it.
    ///
    /// Port of `LineReader::ReadLine` (`core:src/util/string.cpp:35`):
    ///
    /// - `Ok(None)` if the buffer ends before a `\n` is found. The end of the buffer does not end a line; the
    ///   position stays where it was, so that the rest can still be taken with [`Self::read_length`];
    /// - `Err(LineTooLong)` once `max_line_length + 1` bytes have been read without finding a `\n`, even if
    ///   one follows. The position stays where it was.
    ///
    /// Only `\n` ends a line: a lone `\r` is data.
    pub fn read_line(&mut self) -> Result<Option<&'a [u8]>, LineTooLong> {
        let line_start = self.pos;
        while let Some(&c) = self.buf.get(self.pos) {
            // Read a character from the incoming buffer and increment the iterator
            self.pos += 1;
            // If the character we just consumed was \n, the line is terminated.
            // The \n itself does not count against max_line_length.
            if c == b'\n' {
                let mut line = self.buf.get(line_start..self.pos - 1).unwrap_or_default();
                if let [rest @ .., b'\r'] = line {
                    line = rest;
                }
                return Ok(Some(line));
            }
            // If the character we just consumed gives us a line length greater
            // than max_line_length, and we are not at the end of the line (or buffer) yet,
            // that means the line we are currently reading is too long, and we throw.
            if self.pos - line_start > self.max_line_length {
                // Reset iterator
                self.pos = line_start;
                return Err(LineTooLong);
            }
        }
        // End of buffer reached without finding a \n or exceeding max_line_length.
        // Reset the iterator so the rest of the buffer can be read granularly
        // with read_length() and return None to indicate a line was not found.
        self.pos = line_start;
        Ok(None)
    }

    /// Returns the next `len` bytes and moves past them. Ignores the line limit and line ends.
    ///
    /// Port of `LineReader::ReadLength` (`core:src/util/string.cpp:71`). `Err(NotEnoughData)` if fewer than
    /// `len` bytes remain; the position stays where it was. A `len` of 0 always succeeds.
    pub fn read_length(&mut self, len: usize) -> Result<&'a [u8], NotEnoughData> {
        let end = self.pos.checked_add(len).ok_or(NotEnoughData)?;
        let out = self.buf.get(self.pos..end).ok_or(NotEnoughData)?;
        self.pos = end;
        Ok(out)
    }

    /// The number of bytes not yet read. Port of `LineReader::Remaining` (`core:src/util/string.cpp:80`).
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// The number of bytes already read. Port of `LineReader::Consumed` (`core:src/util/string.cpp:85`).
    pub const fn consumed(&self) -> usize {
        self.pos
    }
}
