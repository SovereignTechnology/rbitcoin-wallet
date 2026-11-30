//! Reading a reply as a client: this crate's own design, not a port. The rules are on [`ReplyParser`].

use std::error::Error;
use std::fmt;
use std::mem;

use rbw_coreutil::{LineReader, to_integral, to_integral_hex, trim_bytes};

use crate::MAX_HEADERS_SIZE;
use crate::error::ParseError;
use crate::headers::Headers;
use crate::status::Version;

/// Why a reply was refused. The rule numbers are those of [`ReplyParser`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyError {
    /// Rule 1: a line longer than [`MAX_HEADERS_SIZE`].
    LineTooLong,
    /// Rule 1: a line ended with LF without CR.
    BareLf,
    /// Rule 2: the status line is not `HTTP/1.x NNN[ reason]`.
    BadStatusLine,
    /// Rule 2: a status outside 200 to 599.
    UnsupportedStatus,
    /// Rule 3: a header or trailer line broke one of Core's header rules.
    Header(ParseError),
    /// Rule 4: more than one statement of the body's length.
    AmbiguousLength,
    /// Rule 4: a transfer coding other than `chunked`, or `chunked` on HTTP/1.0.
    UnsupportedTransferEncoding,
    /// Rule 4: `Content-Length` is not a decimal `u64`.
    BadContentLength,
    /// Rule 5: a malformed chunk-size line or chunk terminator.
    BadChunk,
    /// Rule 6: the body is larger than the caller allows.
    BodyTooLarge,
    /// Rule 7: the connection ended inside a reply.
    Truncated,
    /// Rule 7: the connection ended before any byte of a reply.
    ClosedBeforeReply,
    /// [`ReplyParser::feed`] was called after the reply was complete.
    AlreadyComplete,
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LineTooLong => "HTTP reply line too long",
            Self::BareLf => "HTTP reply line ends without CR",
            Self::BadStatusLine => "HTTP reply status line malformed",
            Self::UnsupportedStatus => "HTTP reply status not between 200 and 599",
            Self::Header(error) => return write!(f, "HTTP reply header: {error}"),
            Self::AmbiguousLength => "HTTP reply states its body length more than once",
            Self::UnsupportedTransferEncoding => "HTTP reply transfer coding not supported",
            Self::BadContentLength => "HTTP reply Content-Length malformed",
            Self::BadChunk => "HTTP reply chunk malformed",
            Self::BodyTooLarge => "HTTP reply body too large",
            Self::Truncated => "connection closed inside an HTTP reply",
            Self::ClosedBeforeReply => "connection closed before an HTTP reply",
            Self::AlreadyComplete => "HTTP reply already complete",
        })
    }
}

impl Error for ReplyError {}

impl From<ParseError> for ReplyError {
    fn from(error: ParseError) -> Self {
        match error {
            ParseError::LineTooLong => Self::LineTooLong,
            other => Self::Header(other),
        }
    }
}

/// How a reply's body was delimited (rule 4 of [`ReplyParser`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BodyFraming {
    /// No body: a HEAD reply, a 204 or a 304.
    #[default]
    None,
    /// `Content-Length`, with its value.
    ContentLength(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Neither: the body ran to the end of the connection.
    UntilClose,
}

/// A complete reply as [`ReplyParser`] read it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReceivedReply {
    /// The version of the status line: major 1, minor 0 to 9.
    pub version: Version,
    /// The status, 200 to 599.
    pub status: u16,
    /// The reason phrase, possibly empty. Bytes: nothing says it is text.
    pub reason: Vec<u8>,
    /// The headers, in order. Trailers are not among them.
    pub headers: Headers,
    /// The body, with any chunked coding removed.
    pub body: Vec<u8>,
    /// How the body was delimited.
    pub framing: BodyFraming,
}

impl ReceivedReply {
    /// Whether any `Connection` header lists `token` (comma-separated, any case).
    fn connection_has(&self, token: &[u8]) -> bool {
        self.headers
            .find_all(b"Connection")
            .into_iter()
            .flat_map(|value| value.split(|&c| c == b','))
            .any(|item| trim_bytes(item).eq_ignore_ascii_case(token))
    }

    /// Whether the server leaves the connection open for another request: the body did not run to the
    /// end of the connection, no `Connection` header lists `close`, and the reply is HTTP/1.1 or later
    /// or lists `keep-alive`. For Core's replies this is Core's own `keep_alive`
    /// (`core:src/httpserver.cpp:553-599`), with one exception: its 500 reply says `Connection: close`
    /// and Core leaves the connection open (`core:src/httpserver.cpp:185`); this says false for it.
    pub fn keep_alive(&self) -> bool {
        self.framing != BodyFraming::UntilClose
            && !self.connection_has(b"close")
            && (self.version.minor >= 1 || self.connection_has(b"keep-alive"))
    }
}

/// What [`ReplyParser::feed`] returns when the bytes were acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyProgress {
    /// All bytes were taken and the reply is not complete.
    NeedMore,
    /// The reply is complete.
    Complete {
        /// The reply.
        reply: ReceivedReply,
        /// How many bytes of this call's input belong to it. The rest was not looked at.
        consumed: usize,
    },
}

/// Where the parser is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    StatusLine,
    Headers,
    /// A `Content-Length` body with this many bytes missing.
    Length(u64),
    UntilClose,
    ChunkSize,
    /// Chunk data with this many bytes missing.
    ChunkData(u64),
    /// The empty line after a chunk's data.
    ChunkEnd,
    Trailers,
    Done,
}

/// Reads one reply as a client, incrementally. One value per reply.
///
/// This is the crate's own design. The node link reads `rbitcoin-node`'s replies with it and test tools
/// read the edge's and Core's. Core's only reply reader is inside `bitcoin-cli`
/// (`HTTPClient::ReadResponse`, `core:src/bitcoin-cli.cpp:937`) and is lenient on purpose: there
/// `Transfer-Encoding` wins over `Content-Length` (`:994`), a `Content-Length` of 0 means "read until the
/// connection closes" (`:1089`, `:1104`) and header names are trimmed (`:119`). This reader accepts what
/// a correct HTTP/1.x server sends, which includes every reply [`crate::Request::write_reply`] builds,
/// and refuses the rest. All its rules:
///
/// 1. **Lines.** The status line, each header line, each chunk-size line, the line after a chunk's data
///    and each trailer line end with CR LF; a bare LF is [`ReplyError::BareLf`]. A line of more than
///    [`MAX_HEADERS_SIZE`] bytes before its LF is [`ReplyError::LineTooLong`].
/// 2. **Status line.** `HTTP/1.` and one digit, a space, three digits, then either nothing or a space
///    and a reason phrase without NUL or CR (the phrase may be empty); else
///    [`ReplyError::BadStatusLine`]. A status below 200 or above 599 is
///    [`ReplyError::UnsupportedStatus`]: this client never asks for an interim reply.
/// 3. **Headers.** [`Headers::read`], so Core's rules for request headers: at most [`MAX_HEADERS_SIZE`]
///    bytes for all lines together, a colon in each, no whitespace in a name, no NUL or stray CR, values
///    trimmed. Trailer lines count against the same limit.
/// 4. **Which body.** In this order:
///    - `Transfer-Encoding` together with `Content-Length`, two `Content-Length` lines (equal or not)
///      or two `Transfer-Encoding` lines are [`ReplyError::AmbiguousLength`];
///    - the reply to a HEAD request (the caller says so), a 204 and a 304 have no body, and their
///      length headers are not read further;
///    - `Transfer-Encoding` must be exactly `chunked` (any case) on a reply of HTTP/1.1 or later, else
///      [`ReplyError::UnsupportedTransferEncoding`];
///    - `Content-Length` must be decimal digits only and fit `u64`, else
///      [`ReplyError::BadContentLength`]. Zero is an empty body, complete with the headers;
///    - with neither header the body is everything up to the end of the connection, which the caller
///      reports with [`Self::finish`].
/// 5. **Chunks.** A size line is hexadecimal digits, optionally followed by `;` and an extension that
///    is ignored; no spaces, no sign, no prefix. The data is followed by an empty line. Size 0 ends the
///    body; trailer lines are checked as headers and dropped; an empty line ends the reply. A violation
///    is [`ReplyError::BadChunk`].
/// 6. **Size.** The body may be at most the caller's `max_body_size`. A `Content-Length` or a chunk
///    that would pass it is [`ReplyError::BodyTooLarge`] before its data is read; a body that runs to
///    the end of the connection fails at the byte that passes it. Memory is taken as bytes arrive, never
///    from a number in the reply; between calls at most one unfinished line is buffered.
/// 7. **End of the connection.** Before the first byte it is [`ReplyError::ClosedBeforeReply`] (the
///    server dropped an idle connection: nothing was answered); inside a reply whose end is not the
///    connection's end it is [`ReplyError::Truncated`].
///
/// Bytes after the end of a reply are not consumed: the `consumed` of [`ReplyProgress::Complete`] says
/// where the reply ended.
#[derive(Debug, Clone)]
pub struct ReplyParser {
    max_body_size: u64,
    head_request: bool,
    /// Bytes fed and not yet used: an unfinished line.
    buf: Vec<u8>,
    /// Whether any byte was fed.
    received: bool,
    stage: Stage,
    reply: ReceivedReply,
    /// The first error; it is returned again by every later call.
    failed: Option<ReplyError>,
}

/// `usize` to `u64` without a cast.
fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The next line if it is complete and ends with CR LF (rule 1).
fn read_crlf_line<'a>(reader: &mut LineReader<'a>) -> Result<Option<&'a [u8]>, ReplyError> {
    let start = reader.consumed();
    let Some(line) = reader.read_line().map_err(|_| ReplyError::LineTooLong)? else {
        return Ok(None);
    };
    // The reader drops the LF and one CR before it: with both, it moved two bytes past the line.
    if reader.consumed().saturating_sub(start) != line.len().saturating_add(2) {
        return Err(ReplyError::BareLf);
    }
    Ok(Some(line))
}

/// Whether `lines`, a run of whole lines, has an LF without a CR before it (rule 1).
fn has_bare_lf(lines: &[u8]) -> bool {
    let mut previous = b'\n';
    lines.iter().any(|&c| {
        let bare = c == b'\n' && previous != b'\r';
        previous = c;
        bare
    })
}

impl ReplyParser {
    /// A parser for the reply to one request. `max_body_size` is the largest body accepted (rule 6);
    /// `head_request` says the request was a HEAD, whose reply has no body (rule 4).
    pub fn new(max_body_size: u64, head_request: bool) -> Self {
        Self {
            max_body_size,
            head_request,
            buf: Vec::new(),
            received: false,
            stage: Stage::StatusLine,
            reply: ReceivedReply::default(),
            failed: None,
        }
    }

    /// Takes the next bytes from the connection.
    ///
    /// [`ReplyProgress::NeedMore`] means all of `bytes` was used. [`ReplyProgress::Complete`] carries the
    /// reply and how much of `bytes` it used; bytes after that belong to whatever the server sent next.
    /// An error is final: the same error comes back from every later call.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<ReplyProgress, ReplyError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if self.stage == Stage::Done {
            return Err(ReplyError::AlreadyComplete);
        }
        self.received |= !bytes.is_empty();

        let mut buf = mem::take(&mut self.buf);
        buf.extend_from_slice(bytes);
        let mut reader = LineReader::new(&buf, MAX_HEADERS_SIZE);
        let result = self.advance(&buf, &mut reader);
        let used = reader.consumed().min(buf.len());

        match result {
            Err(error) => {
                self.failed = Some(error);
                Err(error)
            }
            Ok(true) => {
                // What is left over arrived in this call: before it, the buffer held an unfinished
                // line of this reply.
                let left_over = buf.len().saturating_sub(used);
                Ok(ReplyProgress::Complete {
                    reply: mem::take(&mut self.reply),
                    consumed: bytes.len().saturating_sub(left_over),
                })
            }
            Ok(false) => {
                buf.drain(..used);
                self.buf = buf;
                Ok(ReplyProgress::NeedMore)
            }
        }
    }

    /// Reports the end of the connection (rule 7): completes a reply whose body runs to the end of the
    /// connection, and is an error in every other state.
    pub fn finish(self) -> Result<ReceivedReply, ReplyError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        match self.stage {
            Stage::UntilClose => Ok(self.reply),
            Stage::Done => Err(ReplyError::AlreadyComplete),
            Stage::StatusLine if !self.received => Err(ReplyError::ClosedBeforeReply),
            _ => Err(ReplyError::Truncated),
        }
    }

    /// Moves through the stages as far as `reader` (over `buf`) goes. `Ok(true)` when the reply is
    /// complete.
    fn advance(&mut self, buf: &[u8], reader: &mut LineReader<'_>) -> Result<bool, ReplyError> {
        loop {
            match self.stage {
                Stage::StatusLine => {
                    let Some(line) = read_crlf_line(reader)? else {
                        return Ok(false);
                    };
                    self.status_line(line)?;
                    self.stage = Stage::Headers;
                }
                Stage::Headers => {
                    if !self.header_lines(buf, reader, true)? {
                        return Ok(false);
                    }
                    self.stage = self.framing()?;
                }
                Stage::Length(missing) | Stage::ChunkData(missing) => {
                    let chunk = matches!(self.stage, Stage::ChunkData(_));
                    let missing = missing.saturating_sub(self.take(reader, missing)?);
                    self.stage = match (chunk, missing) {
                        (true, 0) => Stage::ChunkEnd,
                        (false, 0) => Stage::Done,
                        (true, _) => Stage::ChunkData(missing),
                        (false, _) => Stage::Length(missing),
                    };
                    if missing > 0 {
                        return Ok(false);
                    }
                }
                Stage::UntilClose => {
                    self.take(reader, u64::MAX)?;
                    return Ok(false);
                }
                Stage::ChunkSize => {
                    let Some(line) = read_crlf_line(reader)? else {
                        return Ok(false);
                    };
                    let digits = line.split(|&c| c == b';').next().unwrap_or_default();
                    let size = std::str::from_utf8(digits)
                        .ok()
                        .and_then(to_integral_hex::<u64>)
                        .ok_or(ReplyError::BadChunk)?;
                    if size > self.room() {
                        return Err(ReplyError::BodyTooLarge);
                    }
                    self.stage = match size {
                        0 => Stage::Trailers,
                        _ => Stage::ChunkData(size),
                    };
                }
                Stage::ChunkEnd => {
                    let Some(line) = read_crlf_line(reader)? else {
                        return Ok(false);
                    };
                    if !line.is_empty() {
                        return Err(ReplyError::BadChunk);
                    }
                    self.stage = Stage::ChunkSize;
                }
                Stage::Trailers => {
                    if !self.header_lines(buf, reader, false)? {
                        return Ok(false);
                    }
                    self.stage = Stage::Done;
                }
                Stage::Done => return Ok(true),
            }
        }
    }

    /// How many more body bytes the caller's limit allows.
    fn room(&self) -> u64 {
        self.max_body_size
            .saturating_sub(len64(self.reply.body.len()))
    }

    /// Moves up to `want` bytes from the reader to the body and says how many (rule 6).
    fn take(&mut self, reader: &mut LineReader<'_>, want: u64) -> Result<u64, ReplyError> {
        let available = reader.remaining();
        let n = usize::try_from(want).map_or(available, |want| want.min(available));
        if len64(n) > self.room() {
            return Err(ReplyError::BodyTooLarge);
        }
        // Cannot fail: `n` is at most what remains.
        let data = reader.read_length(n).map_err(|_| ReplyError::Truncated)?;
        self.reply.body.extend_from_slice(data);
        Ok(len64(n))
    }

    /// Reads header lines (stored) or trailer lines (dropped) and checks their line ends (rules 1, 3).
    /// `Ok(true)` once the empty line was read.
    fn header_lines(
        &mut self,
        buf: &[u8],
        reader: &mut LineReader<'_>,
        write: bool,
    ) -> Result<bool, ReplyError> {
        let start = reader.consumed();
        let done = self.reply.headers.read(reader, write)?;
        let lines = buf.get(start..reader.consumed()).unwrap_or_default();
        if has_bare_lf(lines) {
            return Err(ReplyError::BareLf);
        }
        Ok(done)
    }

    /// Rule 2.
    fn status_line(&mut self, line: &[u8]) -> Result<(), ReplyError> {
        let bad = ReplyError::BadStatusLine;
        let after = line.strip_prefix(b"HTTP/1.").ok_or(bad)?;
        let (&[minor, b' ', hundreds, tens, ones], rest) =
            after.split_first_chunk::<5>().ok_or(bad)?
        else {
            return Err(bad);
        };
        let reason = match rest {
            [] => rest,
            [b' ', reason @ ..] => reason,
            _ => return Err(bad),
        };
        let digits = [minor, hundreds, tens, ones];
        if !digits.iter().all(u8::is_ascii_digit) || reason.iter().any(|&c| c == 0 || c == b'\r') {
            return Err(bad);
        }
        let [minor, hundreds, tens, ones] = digits.map(|c| u16::from(c.saturating_sub(b'0')));
        let status = hundreds * 100 + tens * 10 + ones;
        if !(200..=599).contains(&status) {
            return Err(ReplyError::UnsupportedStatus);
        }
        self.reply.version = Version {
            major: 1,
            minor: u8::try_from(minor).unwrap_or_default(),
        };
        self.reply.status = status;
        self.reply.reason = reason.to_vec();
        Ok(())
    }

    /// Rule 4: decides how the body is delimited, once the headers are in.
    fn framing(&mut self) -> Result<Stage, ReplyError> {
        let headers = &self.reply.headers;
        let transfer_encoding = headers.find_all(b"Transfer-Encoding");
        let content_length = headers.find_all(b"Content-Length");
        if transfer_encoding.len().saturating_add(content_length.len()) > 1 {
            return Err(ReplyError::AmbiguousLength);
        }

        let (framing, stage) = if self.head_request || matches!(self.reply.status, 204 | 304) {
            (BodyFraming::None, Stage::Done)
        } else if let Some(coding) = transfer_encoding.first() {
            if !coding.eq_ignore_ascii_case(b"chunked") || self.reply.version.minor == 0 {
                return Err(ReplyError::UnsupportedTransferEncoding);
            }
            (BodyFraming::Chunked, Stage::ChunkSize)
        } else if let Some(value) = content_length.first() {
            let length = std::str::from_utf8(value)
                .ok()
                .and_then(to_integral::<u64>)
                .ok_or(ReplyError::BadContentLength)?;
            if length > self.max_body_size {
                return Err(ReplyError::BodyTooLarge);
            }
            (BodyFraming::ContentLength(length), Stage::Length(length))
        } else {
            (BodyFraming::UntilClose, Stage::UntilClose)
        };
        self.reply.framing = framing;
        Ok(stage)
    }
}
