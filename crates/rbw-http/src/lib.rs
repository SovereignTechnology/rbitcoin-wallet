//! Bitcoin Core's HTTP/1.x protocol layer, ported without I/O. Built in step S3 of `docs/m0-plan.md`.
//!
//! Core v32.1 has its own HTTP server (`core:src/httpserver.cpp`), and its transport test
//! `interface_http.py` asserts that server's details: a 400 for an oversized header block, the 32 MiB
//! limits, HTTP versions 1.0 to 1.9 echoed in the reply, bare-LF line ends. This crate is the protocol
//! half of that server, byte for byte, with no socket, thread, clock or log in it:
//!
//! * [`Headers`] is `HTTPHeaders`; [`Request`] is `HTTPRequest`: the request line, headers and body
//!   read from a `LineReader`, and [`Request::write_reply`], which decides the reply's headers and
//!   whether the connection stays open. [`Response`] is `HTTPResponse`.
//! * [`Connection`] is the receive side of `HTTPRemoteClient`: bytes in, and per call one of "busy",
//!   "need more", "held back", a complete [`Request`], or the 400 or 413 reply Core writes
//!   ([`ReadOutcome`]). The driver (`rbw-edge`, step S11) does the I/O around it.
//! * [`ReplyParser`] reads a reply as a client. It is not a port: Core has no such reader outside
//!   `bitcoin-cli`. Its rules are on the type.
//!
//! Doc comments cite Core as `core:src/httpserver.cpp:412`: a path and line in the v32.1 tree.
//!
//! # Bytes
//!
//! Core's `std::string` is bytes. The request-target, header names and values and bodies are `Vec<u8>`
//! and `&[u8]` here, kept exactly as received; [`Request::uri_str`] and [`Headers::find_first_str`] are
//! checked UTF-8 views.
//!
//! # What Core does that an HTTP library would not
//!
//! * The reply's version is the request's, so `HTTP/1.7` is answered with `HTTP/1.7`; a request line
//!   that cannot be read is answered as `HTTP/1.1` (`core:src/httpserver.cpp:543`, `:420`).
//! * An HTTP/1.0 reply has no `Date`, and no `Content-Length` unless the request asked for keep-alive
//!   (`core:src/httpserver.cpp:559-580`).
//! * Whether the connection stays open depends on the request alone. A handler's own `Connection:
//!   close` reply header is sent and the connection stays open (`core:src/httpserver.cpp:592-599`).
//! * A 400 or 413 is built from the request as far as it was read, so it can carry `Connection: close`
//!   or be an `HTTP/1.0` reply (`core:src/httpserver.cpp:1107`, `:1119`).
//! * Only the first `Transfer-Encoding` header counts and only if it is exactly `chunked`; then
//!   `Content-Length` is ignored unread (`core:src/httpserver.cpp:434-435`).
//! * Without `Content-Length` or chunked coding a request has no body: bytes after its headers are the
//!   next request (`core:src/httpserver.cpp:509`).
//! * The request-target is not checked beyond "no space, no NUL": it may be empty, may hold a CR, and
//!   is never decoded or normalised (`core:src/httpserver.cpp:391-408`).
//!
//! # Limits and cost
//!
//! Every length here comes from the network before authentication. A line is at most
//! [`MAX_HEADERS_SIZE`] bytes, a header block (trailers included) the same, a body [`MAX_BODY_SIZE`];
//! memory is taken as bytes arrive and never from a declared size. An unfinished line stays in the
//! receive buffer and is scanned again on the next call, as in Core, which costs at most
//! [`MAX_HEADERS_SIZE`] bytes per call; so does the removal of used bytes from the front of the buffer,
//! which the driver keeps small by reading as Core does ([`Connection::wants_receive`]).
//!
//! # Panics
//!
//! No function in this crate panics, whatever its input.

mod client;
mod connection;
mod error;
mod headers;
mod request;
mod response;
mod status;

pub use client::{BodyFraming, ReceivedReply, ReplyError, ReplyParser, ReplyProgress};
pub use connection::{Connection, ReadOutcome, Rejection};
pub use error::ParseError;
pub use headers::Headers;
pub use request::{Request, RequestMethod, RequestState, get_query_parameter_from_uri};
pub use response::{Reply, Response};
pub use status::{StatusCode, Version};

/// Core's `util::LineReader` (`core:src/util/string.h:269`), which the `load_` functions of [`Request`] and
/// [`Headers::read`] take. Re-exported from `rbw-coreutil`.
pub use rbw_coreutil::LineReader;

/// The shortest request line Core accepts: the length of `GET / HTTP/1.0`. Core's
/// `bitcoin_http::MIN_REQUEST_LINE_LENGTH` (`core:src/httpserver.h:72`).
pub const MIN_REQUEST_LINE_LENGTH: usize = b"GET / HTTP/1.0".len();

/// The most bytes one line may have before its `\n`, and the most all header lines of a request may
/// have together, line ends included. Core's `bitcoin_http::MAX_HEADERS_SIZE`
/// (`core:src/httpserver.h:78`).
pub const MAX_HEADERS_SIZE: usize = 8192;

/// The largest request body, 32 MiB. Core's `bitcoin_http::MAX_BODY_SIZE` (`core:src/httpserver.h:82`).
///
/// It is also Core's send-backlog threshold, under the same name: while more than this many reply bytes
/// wait unsent on a connection, its next complete request is held back
/// (`core:src/httpserver.cpp:1134`).
pub const MAX_BODY_SIZE: u64 = 32 * 1024 * 1024;

/// How many bytes Core asks the socket for in one read (`core:src/httpserver.cpp:933`). Core has the
/// number, `0x10000`, without a name; the name is this crate's.
pub const RECV_BUFFER_SIZE: usize = 0x10000;

/// The default of `-rpcthreads`. Core's `DEFAULT_HTTP_THREADS` (`core:src/httpserver.h:34`).
pub const DEFAULT_HTTP_THREADS: i32 = 16;

/// The default of `-rpcworkqueue`. Core's `DEFAULT_HTTP_WORKQUEUE` (`core:src/httpserver.h:40`).
pub const DEFAULT_HTTP_WORKQUEUE: i32 = 64;

/// The default of `-rpcservertimeout`, in seconds. Core's `DEFAULT_HTTP_SERVER_TIMEOUT`
/// (`core:src/httpserver.h:42`).
pub const DEFAULT_HTTP_SERVER_TIMEOUT: i32 = 30;

/// The default of `-rpcmaxconnections`. Core's `DEFAULT_MAX_HTTP_CONNECTIONS`
/// (`core:src/httpserver.h:47`).
pub const DEFAULT_MAX_HTTP_CONNECTIONS: i32 = 16;
