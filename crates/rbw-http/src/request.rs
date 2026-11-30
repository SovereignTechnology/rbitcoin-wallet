//! One request: a port of `class HTTPRequest` (`core:src/httpserver.h:154`, `core:src/httpserver.cpp:378`).

use std::mem;

use rbw_coreutil::{
    LineReader, format_rfc1123_date_time, to_integral, to_integral_hex, trim_bytes, url_decode,
};

use crate::error::ParseError;
use crate::headers::Headers;
use crate::response::{Reply, Response};
use crate::status::{StatusCode, Version};
use crate::{MAX_BODY_SIZE, MIN_REQUEST_LINE_LENGTH};

/// The request method. Port of `enum class HTTPRequestMethod` (`core:src/httpserver.h:49`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestMethod {
    /// Anything but the four below, including their lower-case spellings and the empty string.
    Unknown,
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `HEAD`
    Head,
    /// `PUT`
    Put,
}

impl RequestMethod {
    /// The name Core logs: `GET`, `POST`, `HEAD`, `PUT`, or `unknown`. Port of `RequestMethodString`
    /// (`core:src/httpserver.cpp:117`), the `%s` of `Received a %s request for %s from %s (id=%llu)`
    /// (`core:src/httpserver.cpp:1137`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Head => "HEAD",
            Self::Put => "PUT",
            Self::Unknown => "unknown",
        }
    }
}

/// How far a request has been read. Port of `HTTPRequest::State` (`core:src/httpserver.h:196`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    /// Nothing read yet: the request line is next.
    Init,
    /// The request line was read.
    NeedsHeaders,
    /// The headers were read.
    NeedsBody,
    /// The whole request was read.
    Complete,
    /// Reading failed; nothing more is read into this request.
    Error,
}

/// One HTTP request, filled from a receive buffer line by line, and the headers of its reply.
///
/// Port of `class HTTPRequest` (`core:src/httpserver.h:154`) without its client pointer. Target, header
/// names and values and the body are bytes, kept as received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Core's `m_method`. Core leaves it unset until the request line is read; here it starts as
    /// [`RequestMethod::Unknown`].
    method: RequestMethod,
    /// Core's `m_target`.
    target: Vec<u8>,
    /// Core's `m_version`.
    version: Version,
    /// Core's `m_headers`.
    headers: Headers,
    /// Core's `m_body`.
    body: Vec<u8>,
    /// Core's `m_response_headers`: reply headers set before the reply is written.
    response_headers: Headers,
    /// Core's `m_chunk_size`: the size of the chunk being read, kept between calls.
    chunk_size: Option<u64>,
    /// Core's `m_chunk_read`: how much of that chunk has been read.
    chunk_read: u64,
    /// Core's `m_state`.
    state: RequestState,
}

impl Default for Request {
    fn default() -> Self {
        Self::new()
    }
}

/// `usize` to `u64` without a cast. Lossless on every supported target.
fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `std::string_view::rfind` for the five bytes `HTTP/`.
fn rfind_http(haystack: &[u8]) -> Option<usize> {
    haystack.windows(5).rposition(|window| window == b"HTTP/")
}

/// Core's `m_body += reader.ReadLength(std::min(need, reader.Remaining()))`
/// (`core:src/httpserver.cpp:478-482`, `:525-529`): moves up to `need` bytes from the reader to `body`
/// and says how many.
fn read_into(
    body: &mut Vec<u8>,
    reader: &mut LineReader<'_>,
    need: u64,
) -> Result<u64, ParseError> {
    let buffer_has =
        usize::try_from(need).map_or(reader.remaining(), |n| n.min(reader.remaining()));
    let data = reader.read_length(buffer_has)?;
    body.extend_from_slice(data);
    Ok(len64(data.len()))
}

impl Request {
    /// A request in state [`RequestState::Init`], version 1.1, with nothing in it.
    pub const fn new() -> Self {
        Self {
            method: RequestMethod::Unknown,
            target: Vec::new(),
            version: Version { major: 1, minor: 1 },
            headers: Headers::new(),
            body: Vec::new(),
            response_headers: Headers::new(),
            chunk_size: None,
            chunk_read: 0,
            state: RequestState::Init,
        }
    }

    /// Reads the request line. `Ok(false)` if the buffer has no complete line yet.
    ///
    /// Port of `HTTPRequest::LoadControlData` (`core:src/httpserver.cpp:378`). In Core's order:
    ///
    /// - the line (without `\n` and one `\r` before it) is at least [`MIN_REQUEST_LINE_LENGTH`] bytes;
    /// - it holds no NUL;
    /// - split on every single space it has exactly three parts, so two spaces in a row are an error.
    ///   Tabs do not separate;
    /// - the first part is the method, compared exactly: `GET`, `POST`, `HEAD`, `PUT`, anything else,
    ///   the empty string too, is [`RequestMethod::Unknown`] and no error here;
    /// - the second part is the target, taken as it is. It may be empty, and any byte but space, NUL and
    ///   `\n` can be in it, a `\r` too;
    /// - the last `HTTP/` in the third part is at its start (Core tests `rfind("HTTP/") != 0`), and what
    ///   follows is two parts around one dot, each one character long, the first `1` and the second a
    ///   digit: versions 1.0 to 1.9.
    ///
    /// Method and target are stored before the version is looked at, and the version only once it is
    /// valid: a request refused for its version keeps the default 1.1, which is the version of the 400
    /// reply.
    pub fn load_control_data(&mut self, reader: &mut LineReader<'_>) -> Result<bool, ParseError> {
        let Some(request_line) = reader.read_line()? else {
            return Ok(false);
        };

        // Three words separated by spaces, terminated by \n or \r\n
        if request_line.len() < MIN_REQUEST_LINE_LENGTH {
            return Err(ParseError::RequestLineTooShort);
        }

        // NUL is not a valid tchar and would silently truncate
        // C-string-based parsers rather than being rejected as malformed.
        if request_line.contains(&0) {
            return Err(ParseError::RequestLineNul);
        }

        let mut parts = request_line.split(|&c| c == b' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(ParseError::RequestLineMalformed);
        };

        self.method = match method {
            b"GET" => RequestMethod::Get,
            b"POST" => RequestMethod::Post,
            b"HEAD" => RequestMethod::Head,
            b"PUT" => RequestMethod::Put,
            _ => RequestMethod::Unknown,
        };

        self.target = target.to_vec();

        if rfind_http(version) != Some(0) {
            return Err(ParseError::RequestLineMalformed);
        }

        // Version is exactly two decimal digits separated by a decimal point
        let mut version_parts = version.get(5..).unwrap_or_default().split(|&c| c == b'.');
        let (Some(major), Some(minor), None) = (
            version_parts.next(),
            version_parts.next(),
            version_parts.next(),
        ) else {
            return Err(ParseError::RequestLineMalformed);
        };
        if major.len() != 1 || minor.len() != 1 {
            return Err(ParseError::BadVersion);
        }
        let digit = |part: &[u8]| std::str::from_utf8(part).ok().and_then(to_integral::<u8>);
        match (digit(major), digit(minor)) {
            (Some(1), Some(minor)) if minor <= 9 => {
                self.version = Version { major: 1, minor };
                Ok(true)
            }
            _ => Err(ParseError::BadVersion),
        }
    }

    /// Reads header lines up to the empty line. `Ok(false)` if the buffer ends first; call again with
    /// more. Port of `HTTPRequest::LoadHeaders` (`core:src/httpserver.cpp:426`): the rules are those of
    /// [`Headers::read`].
    pub fn load_headers(&mut self, reader: &mut LineReader<'_>) -> Result<bool, ParseError> {
        self.headers.read(reader, true)
    }

    /// Reads the body, or as much of it as the buffer holds. `Ok(true)` when the body is complete.
    ///
    /// Port of `HTTPRequest::LoadBody` (`core:src/httpserver.cpp:431`). The framing is decided anew on
    /// every call, from the headers:
    ///
    /// 1. If the FIRST `Transfer-Encoding` header is `chunked` in any case, the body is chunked and
    ///    `Content-Length` is not looked at, not even to see that it is a number. A value such as
    ///    `gzip, chunked`, or `chunked` in a second `Transfer-Encoding` line, is not chunked.
    /// 2. Otherwise, with no `Content-Length` header there is no body, whatever follows in the buffer.
    /// 3. Otherwise all `Content-Length` values must be the same bytes
    ///    ([`ParseError::DifferingContentLength`]), the first must be a decimal `u64` with nothing around
    ///    it ([`ParseError::BadContentLength`]: no sign, no space inside, not empty), and it may be at
    ///    most [`MAX_BODY_SIZE`] ([`ParseError::BodyTooLarge`], raised as soon as the headers are in,
    ///    before any body byte is read). Bytes are appended to the body as they arrive.
    ///
    /// Chunked: each chunk is a size line, the data, and an empty line.
    ///
    /// - The size line is cut at its first `;` (extensions are ignored unread), trimmed of Core's
    ///   whitespace, and parsed as hexadecimal `u64` of either case with nothing else in it; failure is
    ///   [`ParseError::BadChunkLength`], also for a number above 64 bits.
    /// - A chunk larger than what is left of [`MAX_BODY_SIZE`] is [`ParseError::ChunkTooLarge`], raised
    ///   at the size line, before the chunk's data.
    /// - The line after the data must be empty ([`ParseError::ChunkNotTerminated`]); `\n` and `\r\n`
    ///   both do.
    /// - A chunk of size 0 ends the body. The trailer lines after it are checked as headers, counted
    ///   against [`crate::MAX_HEADERS_SIZE`] together with the request's headers, and dropped; the empty
    ///   line after them completes the request.
    ///
    /// Size lines and terminators are read through the reader, so each is capped at the reader's line
    /// length ([`ParseError::LineTooLong`]).
    pub fn load_body(&mut self, reader: &mut LineReader<'_>) -> Result<bool, ParseError> {
        let chunked = self
            .headers
            .find_first(b"Transfer-Encoding")
            .is_some_and(|value| value.eq_ignore_ascii_case(b"chunked"));
        if chunked {
            while reader.remaining() > 0 {
                let chunk_size = match self.chunk_size {
                    // We have it saved from a prior I/O loop iteration
                    Some(chunk_size) => chunk_size,
                    None => {
                        let Some(line) = reader.read_line()? else {
                            return Ok(false);
                        };

                        // Allow (but ignore) Chunk Extensions
                        let noext = line.split(|&c| c == b';').next().unwrap_or_default();
                        let Some(chunk_size) = std::str::from_utf8(trim_bytes(noext))
                            .ok()
                            .and_then(to_integral_hex::<u64>)
                        else {
                            return Err(ParseError::BadChunkLength);
                        };
                        self.chunk_size = Some(chunk_size);

                        let body_size = len64(self.body.len());
                        if body_size > MAX_BODY_SIZE
                            || chunk_size > MAX_BODY_SIZE.saturating_sub(body_size)
                        {
                            return Err(ParseError::ChunkTooLarge);
                        }
                        chunk_size
                    }
                };

                // Last chunk has size 0
                if chunk_size == 0 {
                    // Validate Chunked Trailer section, which is used for
                    // additional headers sent at the end of the message.
                    // Data consumed here is counted towards MAX_HEADERS_SIZE
                    // along with the headers we read in the beginning of the request.
                    // At this time we ignore and drop these data after validating.
                    return self.headers.read(reader, false);
                }

                // We have not read the entire chunk from the buffer yet
                if self.chunk_read < chunk_size {
                    // Get what we can from the buffer, pack it onto body and update state
                    let chunk_need = chunk_size.saturating_sub(self.chunk_read);
                    let buffer_has = read_into(&mut self.body, reader, chunk_need)?;
                    self.chunk_read = self.chunk_read.saturating_add(buffer_has);
                }

                // Even though every chunk size is explicitly declared,
                // they are still terminated by a CRLF we don't need,
                // just consume it here.
                if self.chunk_read == chunk_size {
                    let Some(crlf) = reader.read_line()? else {
                        // CRLF not found before end of buffer: it has not been received by our socket yet.
                        return Ok(false);
                    };
                    // CRLF was found but there was unexpected data after the chunk_sized chunk
                    if !crlf.is_empty() {
                        return Err(ParseError::ChunkNotTerminated);
                    }

                    // Clear state for next chunk
                    self.chunk_size = None;
                    self.chunk_read = 0;
                }
            }

            // We read all the chunks but never got the last chunk, wait for client to send more
            Ok(false)
        } else {
            // No Content-length or Transfer-Encoding header means no body
            let mut values = self.headers.find_all(b"Content-Length").into_iter();
            let Some(first) = values.next() else {
                return Ok(true);
            };

            // Duplicate Content-Length headers are allowed only if they all have the same value
            if values.any(|value| value != first) {
                return Err(ParseError::DifferingContentLength);
            }

            let Some(content_length) = std::str::from_utf8(first).ok().and_then(to_integral::<u64>)
            else {
                return Err(ParseError::BadContentLength);
            };

            if content_length > MAX_BODY_SIZE {
                return Err(ParseError::BodyTooLarge);
            }

            // A large body may arrive over multiple I/O loop iterations. Copy
            // whatever the buffer has now; the body's size tracks our progress.
            let body_need = content_length.saturating_sub(len64(self.body.len()));
            read_into(&mut self.body, reader, body_need)?;

            Ok(len64(self.body.len()) == content_length)
        }
    }

    /// Whether the request's first `Connection` header is `token` in any case
    /// (`core:src/httpserver.cpp:560-561`, `:592-593`). The whole value is compared: `keep-alive, TE`
    /// is neither `keep-alive` nor `close`.
    fn connection_is(&self, token: &[u8]) -> bool {
        self.headers
            .find_first(b"Connection")
            .is_some_and(|value| value.eq_ignore_ascii_case(token))
    }

    /// Builds the head of the reply to this request and decides whether the connection stays open.
    ///
    /// Port of `HTTPRequest::WriteReply` (`core:src/httpserver.cpp:535`), line for line. Core takes the
    /// body and uses only its size (`core:src/httpserver.cpp:584`); the bytes are added by
    /// `HTTPRemoteClient::Send`, here [`Reply::to_bytes`]. Core reads the clock (`:572`); here the time
    /// is `now_seconds`, unix seconds. The headers, in this order:
    ///
    /// 1. the headers set with [`Self::write_header`], which this call takes away from the request;
    /// 2. on HTTP/1.0 only, when the request's first `Connection` header is `keep-alive`:
    ///    `Connection: keep-alive`;
    /// 3. on HTTP/1.1 to 1.9: `Date`, in RFC 1123 form. HTTP/1.0 replies have no `Date`;
    /// 4. `Content-Length: <reply_body_len>` when the status has a body ([`StatusCode::needs_body`]) and
    ///    the request is HTTP/1.1 or later, or HTTP/1.0 with keep-alive. Other HTTP/1.0 replies have
    ///    none: the end of the connection ends the body;
    /// 5. `Content-Type: text/html; charset=ISO-8859-1` when the status has a body and step 1 brought no
    ///    `Content-Type`;
    /// 6. when the request's first `Connection` header is `close`: every `Connection` header so far is
    ///    removed and `Connection: close` is added last.
    ///
    /// [`Reply::keep_alive`] is true for HTTP/1.1 and later, and for HTTP/1.0 with `Connection:
    /// keep-alive`, unless the request said `Connection: close`. Only the REQUEST decides it: a
    /// `Connection: close` header set with [`Self::write_header`] is sent but does not close the
    /// connection (`core:src/httpserver.cpp:185` does that, and the connection stays open).
    ///
    /// It works on a request in any state. For one that failed to parse it uses what was read before
    /// the error, which is how Core's 400 and 413 replies get their version and `Connection` header
    /// (`core:src/httpserver.cpp:1107`, `:1119`).
    pub fn write_reply(
        &mut self,
        status: StatusCode,
        reply_body_len: usize,
        now_seconds: i64,
    ) -> Reply {
        let mut res = Response {
            // Response version matches request version
            version: self.version,
            // Add response code
            status,
            // Some response headers are determined in advance and stored in the request
            headers: mem::take(&mut self.response_headers),
        };

        // Response headers are different if no body is needed
        let needs_body = status.needs_body();
        let mut needs_content_length = false;

        let mut keep_alive = false;

        // Expected response headers depend on protocol version
        if self.version.major == 1 {
            // HTTP/1.0
            if self.version.minor == 0 && self.connection_is(b"keep-alive") {
                res.headers.write("Connection", "keep-alive");
                keep_alive = true;
                // HTTP/1.0 connections are closed by default so EOF is sufficient
                // to indicate end of the body. Adding Content-Length a special case.
                needs_content_length = needs_body;
            }

            // HTTP/1.1
            if self.version.minor >= 1 {
                res.headers
                    .write("Date", format_rfc1123_date_time(now_seconds));

                // HTTP/1.1 connections are kept alive by default and always require Content-Length.
                needs_content_length = needs_body;

                // Default for HTTP/1.1
                keep_alive = true;
            }
        }

        if needs_content_length {
            res.headers
                .write("Content-Length", reply_body_len.to_string());
        }

        if needs_body && res.headers.find_first(b"Content-Type").is_none() {
            // Default type from libevent evhttp_new_object()
            res.headers
                .write("Content-Type", "text/html; charset=ISO-8859-1");
        }

        if self.connection_is(b"close") {
            // Might not exist already but we need to replace it, not append to it
            res.headers.remove_all(b"Connection");

            res.headers.write("Connection", "close");
            keep_alive = false;
        }

        Reply {
            response: res,
            keep_alive,
        }
    }

    /// [`Self::write_reply`] after adding the reply header `Cache-Control: no-store`. Port of
    /// `WriteNoStoreErrorReply` (`core:src/httpserver.cpp:130`), which Core uses for every reply of its
    /// own making: 400 and 413 (`:1107`, `:1119`), 405 for an unknown method (`:142`), 404 for an
    /// unknown path (`:198`), 503 (`:168`, `:194`, `:205`) and 500 (`:187`).
    pub fn write_no_store_error_reply(
        &mut self,
        status: StatusCode,
        reply_body_len: usize,
        now_seconds: i64,
    ) -> Reply {
        self.write_header("Cache-Control", "no-store");
        self.write_reply(status, reply_body_len, now_seconds)
    }

    /// The version of the request line, 1.1 until one was read. Port of `HTTPRequest::GetVersion`
    /// (`core:src/httpserver.h:181`).
    pub const fn version(&self) -> Version {
        self.version
    }

    /// The request-target as received: no decoding, no normalising, query and fragment included. Port
    /// of `HTTPRequest::GetURI` (`core:src/httpserver.h:186`).
    pub fn uri(&self) -> &[u8] {
        &self.target
    }

    /// [`Self::uri`] as text; `None` when it is not UTF-8.
    pub fn uri_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.target).ok()
    }

    /// The method. Port of `HTTPRequest::GetRequestMethod` (`core:src/httpserver.h:188`).
    pub const fn method(&self) -> RequestMethod {
        self.method
    }

    /// The decoded value of query parameter `key` of the target. Port of
    /// `HTTPRequest::GetQueryParameter` (`core:src/httpserver.cpp:666`); see
    /// [`get_query_parameter_from_uri`].
    pub fn query_parameter(&self, key: &[u8]) -> Option<Vec<u8>> {
        get_query_parameter_from_uri(&self.target, key)
    }

    /// The value of the first request header named `hdr`, in any case. Port of `HTTPRequest::GetHeader`
    /// (`core:src/httpserver.cpp:698`).
    pub fn header(&self, hdr: &[u8]) -> Option<&[u8]> {
        self.headers.find_first(hdr)
    }

    /// The request headers read so far. Core keeps them private (`core:src/httpserver.h:210`).
    pub const fn headers(&self) -> &Headers {
        &self.headers
    }

    /// The body read so far. Port of `HTTPRequest::ReadBody` (`core:src/httpserver.h:191`), which
    /// returns a copy.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Takes the body out of the request, leaving it empty, so that a handler can own up to 32 MiB
    /// without a copy. Not in Core. The request still writes its reply afterwards.
    pub fn take_body(&mut self) -> Vec<u8> {
        mem::take(&mut self.body)
    }

    /// Adds a header to the reply that [`Self::write_reply`] will build. Port of
    /// `HTTPRequest::WriteHeader` (`core:src/httpserver.cpp:703`). Nothing is checked or replaced.
    pub fn write_header(&mut self, hdr: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.response_headers.write(hdr, value);
    }

    /// The declared size of the chunk being read, if a chunk is open. It stays `Some(0)` while the
    /// trailers are read. Port of `HTTPRequest::GetChunkSize` (`core:src/httpserver.h:193`).
    pub const fn chunk_size(&self) -> Option<u64> {
        self.chunk_size
    }

    /// How many bytes of the open chunk have been read. Port of `HTTPRequest::GetChunkProgress`
    /// (`core:src/httpserver.h:194`).
    pub const fn chunk_progress(&self) -> u64 {
        self.chunk_read
    }

    /// How far the request has been read. Port of `HTTPRequest::GetState` (`core:src/httpserver.h:203`).
    /// The `load_` functions do not change it; [`crate::Connection`] does.
    pub const fn state(&self) -> RequestState {
        self.state
    }

    /// Port of `HTTPRequest::SetState` (`core:src/httpserver.h:204`), which only
    /// `HTTPRemoteClient::ReadRequest` calls.
    pub(crate) fn set_state(&mut self, state: RequestState) {
        self.state = state;
    }
}

/// The value of parameter `key` in the query part of `uri`, percent-decoded.
///
/// Port of `GetQueryParameterFromUri` (`core:src/httpserver.cpp:673`):
///
/// - the query starts after the first `?` and ends before the first `#` after it; without a `?` there
///   are no parameters, also when the text has `&` and `=` in it;
/// - it is split on every `&`; in each piece the name ends at the first `=`;
/// - `key` is compared with the DECODED name (`UrlDecode`, `core:src/common/url.cpp:13`), so `%70` finds
///   `p`; the first piece that matches wins;
/// - the value is decoded after the split, so `%26` and `%3D` in it are data. A piece without `=` has
///   the empty value. `+` stays `+`, and a `%` that does not start two hex digits stays as it is.
pub fn get_query_parameter_from_uri(uri: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    // find query in URI
    let start = uri.iter().position(|&c| c == b'?')?;
    let after = uri.get(start.saturating_add(1)..).unwrap_or_default();
    let query = after.split(|&c| c == b'#').next().unwrap_or_default();
    // find requested parameter in query
    for param in query.split(|&c| c == b'&') {
        let mut pieces = param.splitn(2, |&c| c == b'=');
        let name = pieces.next().unwrap_or_default();
        if key == url_decode(name).as_slice() {
            return Some(pieces.next().map(url_decode).unwrap_or_default());
        }
    }
    None
}
