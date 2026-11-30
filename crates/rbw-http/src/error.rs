//! The errors Core's request parser throws, as one enum.

use std::error::Error;
use std::fmt;

use rbw_coreutil::{LineTooLong, NotEnoughData};

use crate::status::StatusCode;

/// Why a request (or a header block) was refused.
///
/// Core throws `std::runtime_error` with a text, or `bitcoin_http::ContentTooLargeError`
/// (`core:src/httpserver.h:86`) for the two body-size cases. [`ParseError::what`] is that text, byte for
/// byte, and [`ParseError::is_content_too_large`] says which of the two exception types it is. Each variant
/// names the `throw` it stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// A line ran past [`crate::MAX_HEADERS_SIZE`] bytes before its `\n` (`core:src/util/string.cpp:60`,
    /// thrown by the `LineReader` that `core:src/httpserver.cpp:1226` builds).
    LineTooLong,
    /// `LineReader::ReadLength` was asked for more than the buffer holds (`core:src/util/string.cpp:74`).
    /// Not reachable from this crate: every length is first cut to what remains
    /// (`core:src/httpserver.cpp:479`, `:526`).
    NotEnoughData,
    /// The header lines, their terminators included, came to more than [`crate::MAX_HEADERS_SIZE`]
    /// bytes (`core:src/httpserver.cpp:305`).
    HeadersTooLarge,
    /// A header line holds a NUL or a `\r` that is not part of its line ending
    /// (`core:src/httpserver.cpp:322`).
    HeaderInvalidCharacter,
    /// A header line has no `:` (`core:src/httpserver.cpp:328`).
    HeaderMissingColon,
    /// The part of a header line before its first `:` holds whitespace (`core:src/httpserver.cpp:333`).
    HeaderNameWhitespace,
    /// A header line starts with `:` (`core:src/httpserver.cpp:340`).
    HeaderNameEmpty,
    /// The request line is shorter than [`crate::MIN_REQUEST_LINE_LENGTH`] (`core:src/httpserver.cpp:386`).
    RequestLineTooShort,
    /// The request line holds a NUL (`core:src/httpserver.cpp:391`).
    RequestLineNul,
    /// The request line is not three space-separated parts, or its third part is not `HTTP/` followed by
    /// two dot-separated fields (`core:src/httpserver.cpp:394`, `:410`, `:415`).
    RequestLineMalformed,
    /// The version is not `1.0` to `1.9` (`core:src/httpserver.cpp:416`, `:419`).
    BadVersion,
    /// A chunk-size line is not a hexadecimal number (`core:src/httpserver.cpp:453`).
    BadChunkLength,
    /// A chunk would take the body past [`crate::MAX_BODY_SIZE`] (`core:src/httpserver.cpp:457`). A
    /// `ContentTooLargeError`.
    ChunkTooLarge,
    /// The bytes after a chunk's data are not an empty line (`core:src/httpserver.cpp:496`).
    ChunkNotTerminated,
    /// Two `Content-Length` headers disagree (`core:src/httpserver.cpp:515`).
    DifferingContentLength,
    /// `Content-Length` is not a decimal number that fits 64 bits (`core:src/httpserver.cpp:519`).
    BadContentLength,
    /// `Content-Length` is above [`crate::MAX_BODY_SIZE`] (`core:src/httpserver.cpp:521`). A
    /// `ContentTooLargeError`.
    BodyTooLarge,
}

impl ParseError {
    /// The exception's `what()`: the text Core puts in its log line (`core:src/httpserver.cpp:1105`,
    /// `:1116`).
    pub const fn what(self) -> &'static str {
        match self {
            Self::LineTooLong => "max_line_length exceeded by LineReader",
            Self::NotEnoughData => "Not enough data in buffer",
            Self::HeadersTooLarge => "HTTP headers exceed size limit",
            Self::HeaderInvalidCharacter => "Header contains invalid character",
            Self::HeaderMissingColon => "HTTP header missing colon (:)",
            Self::HeaderNameWhitespace => "Invalid header field-name contains whitespace",
            Self::HeaderNameEmpty => "Empty HTTP header name",
            Self::RequestLineTooShort => "HTTP request line too short",
            Self::RequestLineNul => "Invalid request line contains NUL",
            Self::RequestLineMalformed => "HTTP request line malformed",
            Self::BadVersion => "HTTP bad version",
            Self::BadChunkLength => "Cannot parse chunk length value",
            Self::ChunkTooLarge => "Chunk will exceed max body size",
            Self::ChunkNotTerminated => "Improperly terminated chunk",
            Self::DifferingContentLength => "Differing Content-Length values",
            Self::BadContentLength => "Cannot parse Content-Length value",
            Self::BodyTooLarge => "Max body size exceeded",
        }
    }

    /// Whether Core throws this as `ContentTooLargeError` (`core:src/httpserver.h:86`), which
    /// `TryReadRequest` catches first (`core:src/httpserver.cpp:1099`).
    pub const fn is_content_too_large(self) -> bool {
        matches!(self, Self::ChunkTooLarge | Self::BodyTooLarge)
    }

    /// The status of the reply `TryReadRequest` writes for it: 413 for a `ContentTooLargeError`
    /// (`core:src/httpserver.cpp:1107`), 400 for everything else (`core:src/httpserver.cpp:1119`).
    pub const fn status(self) -> StatusCode {
        if self.is_content_too_large() {
            StatusCode::CONTENT_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.what())
    }
}

impl Error for ParseError {}

impl From<LineTooLong> for ParseError {
    fn from(_: LineTooLong) -> Self {
        Self::LineTooLong
    }
}

impl From<NotEnoughData> for ParseError {
    fn from(_: NotEnoughData) -> Self {
        Self::NotEnoughData
    }
}
