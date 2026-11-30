//! Header lines: a port of `class HTTPHeaders` (`core:src/httpserver.h:91`, `core:src/httpserver.cpp:265`).

use rbw_coreutil::{LineReader, trim_bytes};

use crate::MAX_HEADERS_SIZE;
use crate::error::ParseError;

/// The whitespace that may not occur in a header name: `" \t\n\r\f\v"` (`core:src/httpserver.cpp:333`).
const NAME_WHITESPACE: &[u8] = b" \t\n\r\x0c\x0b";

/// An ordered list of header lines, as (name, value) pairs of bytes.
///
/// Port of `class HTTPHeaders` (`core:src/httpserver.h:91`). A list and not a map: names may repeat, and
/// the order in which lines were written is the order in which they are found and printed
/// (`core:src/httpserver.h:127`). Names are compared without regard to the case of `A` to `Z` and are
/// stored as given. Names and values are bytes: Core never checks that they are text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    /// Core's `m_headers`.
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Core's `m_consumed`: the bytes [`Self::read`] has taken so far, for the size limit.
    consumed: usize,
}

impl Headers {
    /// An empty list.
    pub const fn new() -> Self {
        Self {
            headers: Vec::new(),
            consumed: 0,
        }
    }

    /// The value of the first header named `key`. Port of `HTTPHeaders::FindFirst`
    /// (`core:src/httpserver.cpp:265`), which returns a copy; this borrows.
    pub fn find_first(&self, key: &[u8]) -> Option<&[u8]> {
        self.values(key).next()
    }

    /// [`Self::find_first`] as text; `None` also when the value is not UTF-8.
    pub fn find_first_str(&self, key: &[u8]) -> Option<&str> {
        self.find_first(key)
            .and_then(|value| std::str::from_utf8(value).ok())
    }

    /// The values of every header named `key`, in order. Port of `HTTPHeaders::FindAll`
    /// (`core:src/httpserver.cpp:275`).
    pub fn find_all(&self, key: &[u8]) -> Vec<&[u8]> {
        self.values(key).collect()
    }

    /// The values of the headers named `key`. `CaseInsensitiveEqual`
    /// (`core:src/util/strencodings.cpp:430`) is `eq_ignore_ascii_case`: only `A` to `Z` fold.
    fn values<'a>(&'a self, key: &[u8]) -> impl Iterator<Item = &'a [u8]> {
        self.headers
            .iter()
            .filter(move |(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.as_slice())
    }

    /// Appends a header line. Nothing is checked or replaced: a second line with the same name is a
    /// second line. Port of `HTTPHeaders::Write` (`core:src/httpserver.cpp:286`).
    pub fn write(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.headers.push((key.into(), value.into()));
    }

    /// Removes every header named `key`. Port of `HTTPHeaders::RemoveAll`
    /// (`core:src/httpserver.cpp:291`).
    pub fn remove_all(&mut self, key: &[u8]) {
        self.headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case(key));
    }

    /// Every (name, value) pair in order. Core has no such accessor (`m_headers` is private); it is here
    /// for logs and for passing a header block on.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.headers
            .iter()
            .map(|(name, value)| (name.as_slice(), value.as_slice()))
    }

    /// The number of header lines.
    pub const fn len(&self) -> usize {
        self.headers.len()
    }

    /// Whether there is no header line.
    pub const fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// Reads header lines from `reader` up to and including the empty line that ends the block.
    ///
    /// Port of `HTTPHeaders::Read` (`core:src/httpserver.cpp:299`):
    ///
    /// - `Ok(true)` once the empty line was read; `Ok(false)` when the buffer ends first. Every complete
    ///   line before that has been taken (and stored, if `write`), so the next call continues with the
    ///   bytes that follow [`LineReader::consumed`]. A line without its `\n` is left unread;
    /// - a line ends with `\n`; one `\r` before it is dropped (`core:src/util/string.cpp:35`). A bare
    ///   `\n` is as good as `\r\n`, also for the empty line;
    /// - all lines read by this value over all calls, terminators and the empty line included, may come
    ///   to [`MAX_HEADERS_SIZE`] bytes; one more is [`ParseError::HeadersTooLarge`]. The count is checked
    ///   after each line, so a block is refused at the line that crosses the limit;
    /// - a line with a NUL or another `\r` in it is [`ParseError::HeaderInvalidCharacter`]; without a
    ///   `:` it is [`ParseError::HeaderMissingColon`]; the name is everything before the first `:`, and
    ///   one of space, `\t`, `\n`, `\r`, `\f`, `\v` in it is [`ParseError::HeaderNameWhitespace`] (so a
    ///   folded continuation line is refused); an empty name is [`ParseError::HeaderNameEmpty`]. The
    ///   checks run in this order. Nothing else about a name is checked: control characters and bytes
    ///   above 0x7f pass;
    /// - the value is everything after the first `:` with Core's whitespace trimmed from both ends
    ///   (`core:src/util/string.h:163`). It may be empty and may hold more colons;
    /// - with `write` false the lines are checked and counted but not stored: Core reads chunked trailers
    ///   this way (`core:src/httpserver.cpp:472`).
    ///
    /// After an error the value keeps the lines stored before the bad one; its byte count is not updated.
    pub fn read(&mut self, reader: &mut LineReader<'_>, write: bool) -> Result<bool, ParseError> {
        let start = reader.consumed();
        while let Some(line) = reader.read_line()? {
            if self.consumed_with(reader, start) > MAX_HEADERS_SIZE {
                return Err(ParseError::HeadersTooLarge);
            }

            // An empty line indicates end of the headers section
            if line.is_empty() {
                // Ensure all headers are accounted for in case there is a chunked trailer
                self.consumed = self.consumed_with(reader, start);
                return Ok(true);
            }

            // "Field values containing CR, LF, or NUL characters are invalid and dangerous"
            if line.iter().any(|c| matches!(c, b'\r' | b'\n' | 0)) {
                return Err(ParseError::HeaderInvalidCharacter);
            }

            // Header line must have at least one ":"
            // keys are not allowed to have delimiters like ":" but values are
            let mut parts = line.splitn(2, |&c| c == b':');
            let key = parts.next().unwrap_or_default();
            let Some(value) = parts.next() else {
                return Err(ParseError::HeaderMissingColon);
            };

            // Whitespace is strictly not allowed in the field-name (key)
            if key.iter().any(|c| NAME_WHITESPACE.contains(c)) {
                return Err(ParseError::HeaderNameWhitespace);
            }
            // Whitespace is optional in the value and can be trimmed
            let value = trim_bytes(value);

            if key.is_empty() {
                return Err(ParseError::HeaderNameEmpty);
            }

            if write {
                self.write(key, value);
            }
        }

        // We have not received all the request headers yet.
        // Keep track of how much data we have already consumed to enforce
        // the total limit over multiple read operations.
        self.consumed = self.consumed_with(reader, start);

        Ok(false)
    }

    /// Core's `reader.Consumed() - start + m_consumed`.
    fn consumed_with(&self, reader: &LineReader<'_>, start: usize) -> usize {
        reader
            .consumed()
            .saturating_sub(start)
            .saturating_add(self.consumed)
    }

    /// The header block as it goes on the wire: `Name: value\r\n` per line, then the empty line `\r\n`.
    /// Port of `HTTPHeaders::Stringify` (`core:src/httpserver.cpp:355`). Nothing is escaped or checked.
    pub fn stringify(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, value) in &self.headers {
            out.extend_from_slice(key);
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }

        // Headers are terminated by an empty line
        out.extend_from_slice(b"\r\n");

        out
    }
}
