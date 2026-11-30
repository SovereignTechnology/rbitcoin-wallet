//! One connection's receive side: the protocol half of `class HTTPRemoteClient`
//! (`core:src/httpserver.h:492`), without its socket, locks, clock and log.

use rbw_coreutil::LineReader;

use crate::error::ParseError;
use crate::request::{Request, RequestState};
use crate::response::Reply;
use crate::status::StatusCode;
use crate::{MAX_BODY_SIZE, MAX_HEADERS_SIZE};

/// What [`Connection::try_read_request`] found. Core's `TryReadRequest` returns a request or `nullptr`;
/// the variants other than [`ReadOutcome::Complete`] are its reasons for `nullptr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    /// The request taken earlier has no reply yet (`m_req_busy`, `core:src/httpserver.cpp:1090`).
    /// Nothing was read.
    Busy,
    /// The request in progress needs more bytes, or the buffer is empty. Everything usable was taken
    /// out of the buffer; [`Connection::request`] shows how far the request got.
    Incomplete,
    /// A request is complete but stays with the connection, because more than [`MAX_BODY_SIZE`] bytes
    /// of replies are waiting to be sent (`core:src/httpserver.cpp:1131-1134`). Core does not log it
    /// yet. A later call hands it out.
    Held,
    /// A complete request, removed from the connection, which is now busy until
    /// [`Connection::reply_queued`]. This is where Core logs `Received a %s request for %s from %s
    /// (id=%llu)` (`core:src/httpserver.cpp:1135`). Bytes after the request stay in the buffer.
    Complete(Request),
    /// The request is unreadable. The reply Core writes is in the value; after it the connection is to
    /// be closed.
    Rejected(Rejection),
    /// An earlier call returned [`ReadOutcome::Rejected`]: nothing is read any more
    /// (`core:src/httpserver.cpp:1248`).
    Failed,
}

/// A refused request and Core's answer to it (`core:src/httpserver.cpp:1099-1122`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// Why. [`ParseError::what`] is the last `%s` of Core's log line: `HTTP request body too large from
    /// client %s (id=%llu): %s` for a 413 (`core:src/httpserver.cpp:1100`), `Error reading HTTP request
    /// from client %s (id=%llu): %s` for a 400 (`core:src/httpserver.cpp:1111`).
    pub error: ParseError,
    /// 413 for a body over the limit, else 400.
    pub status: StatusCode,
    /// The reply, with an empty body: `WriteNoStoreErrorReply` on the request as far as it was read.
    /// Its `keep_alive` does not matter: Core sets `m_disconnect` (`core:src/httpserver.cpp:1108`,
    /// `:1120`).
    pub reply: Reply,
}

/// The receive buffer of one connection and the request being read from it.
///
/// Port of the parsing members of `class HTTPRemoteClient` (`core:src/httpserver.h:492`):
/// `m_recv_buffer`, `m_total_bytes_received`, `m_req`, `m_req_busy`, `m_keep_alive`, and of
/// `TryReadRequest` and `ReadRequest`. The driver owns the socket, the send buffer, the idle timer and
/// the log. Its loop is Core's (`core:src/httpserver.cpp:890-929`): send what is queued; read from the
/// socket only when [`Self::wants_receive`] and nothing is waiting to be sent; pass the bytes to
/// [`Self::receive`]; then call [`Self::try_read_request`] once per turn, whether or not anything was
/// read.
#[derive(Debug, Clone, Default)]
pub struct Connection {
    /// Core's `m_recv_buffer`.
    recv_buffer: Vec<u8>,
    /// Core's `m_total_bytes_received`.
    total_bytes_received: u64,
    /// Core's `m_req`: the request being read, or held, or failed.
    req: Option<Request>,
    /// Core's `m_req_busy`.
    req_busy: bool,
    /// Core's `m_keep_alive`.
    keep_alive: bool,
    /// Core's `m_disconnect`, as far as this crate sets it.
    disconnect: bool,
}

impl Connection {
    /// A connection with nothing received.
    pub const fn new() -> Self {
        Self {
            recv_buffer: Vec::new(),
            total_bytes_received: 0,
            req: None,
            req_busy: false,
            keep_alive: false,
            disconnect: false,
        }
    }

    /// Appends bytes read from the socket to the receive buffer and counts them.
    ///
    /// Port of the data branch of `HTTPRemoteClient::Receive` (`core:src/httpserver.cpp:957-979`). Core
    /// reads at most [`crate::RECV_BUFFER_SIZE`] bytes per call and then logs `Received %d bytes from %s
    /// (id=%llu): total=%llu buffered=%zu`, with [`Self::total_bytes_received`] and the length of
    /// [`Self::recv_buffer`] after this call. A read of zero bytes is the end of the stream in Core
    /// (`:950`), handled by the driver; here empty `data` changes nothing. The buffer has no cap of its
    /// own: it stays small because the driver reads only when [`Self::wants_receive`].
    pub fn receive(&mut self, data: &[u8]) {
        self.recv_buffer.extend_from_slice(data);
        let nrecv = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.total_bytes_received = self.total_bytes_received.saturating_add(nrecv);
    }

    /// Tries to take one complete request out of the receive buffer.
    ///
    /// Port of `HTTPRemoteClient::TryReadRequest` (`core:src/httpserver.cpp:1085`) and `ReadRequest`
    /// (`core:src/httpserver.cpp:1222`). `send_buffer_len` is the number of reply bytes of this
    /// connection not yet written to the socket; `now_seconds` (unix seconds) dates the error reply.
    ///
    /// - While a request is out and unanswered: [`ReadOutcome::Busy`], and the buffer is not looked at.
    ///   A bad request behind a slow one is therefore refused only after the slow one's reply.
    /// - Otherwise the request in progress (a new one if there is none, also when the buffer is empty)
    ///   is advanced: request line, headers, body, each as far as the bytes go. The bytes used are
    ///   removed from the buffer; a line without its `\n` stays and is scanned again next time, which
    ///   costs at most [`MAX_HEADERS_SIZE`] bytes per call, as in Core.
    /// - On an error the request goes to [`RequestState::Error`], the whole buffer is dropped, the reply
    ///   is built and [`Self::must_disconnect`] turns true: [`ReadOutcome::Rejected`].
    /// - A complete request is handed out, unless `send_buffer_len` is above [`MAX_BODY_SIZE`].
    ///
    /// Only one request is taken per call, as in Core's loop.
    pub fn try_read_request(&mut self, send_buffer_len: usize, now_seconds: i64) -> ReadOutcome {
        // If we are already handling a request from this client, do nothing.
        if self.req_busy {
            return ReadOutcome::Busy;
        }

        let req = self.req.get_or_insert_with(Request::new);
        if req.state() == RequestState::Error {
            return ReadOutcome::Failed;
        }

        // Read data from the buffer into the current request
        if let Err(error) = read_request(&mut self.recv_buffer, req) {
            // We failed to read a complete request from the buffer
            let status = error.status();
            let reply = req.write_no_store_error_reply(status, 0, now_seconds);
            // What `Send` and the `catch` blocks leave behind.
            self.keep_alive = reply.keep_alive;
            self.req_busy = false;
            self.disconnect = true;
            return ReadOutcome::Rejected(Rejection {
                error,
                status,
                reply,
            });
        }

        // If the request is ready, hand it to a worker.
        if req.state() == RequestState::Complete {
            // Unless this client's send buffer is full: in that case hold the
            // parsed request here instead of moving it to a worker.
            if u64::try_from(send_buffer_len).unwrap_or(u64::MAX) > MAX_BODY_SIZE {
                return ReadOutcome::Held;
            }
            if let Some(req) = self.req.take() {
                self.req_busy = true;
                return ReadOutcome::Complete(req);
            }
        }

        ReadOutcome::Incomplete
    }

    /// Records that the reply to the request taken with [`ReadOutcome::Complete`] is in the send buffer:
    /// the connection is no longer busy, and `keep_alive` (from [`Reply::keep_alive`]) says what happens
    /// once the buffer is written out. Port of the flag updates of `HTTPRemoteClient::Send`
    /// (`core:src/httpserver.cpp:608`, `:654`).
    pub fn reply_queued(&mut self, keep_alive: bool) {
        self.keep_alive = keep_alive;
        // Signal to the I/O loop that we are ready to handle the next request.
        self.req_busy = false;
    }

    /// The request being read, held back or failed; `None` before the first call of
    /// [`Self::try_read_request`] and after a request was handed out. Port of
    /// `HTTPRemoteClient::GetRequest` (`core:src/httpserver.h:532`).
    pub const fn request(&self) -> Option<&Request> {
        self.req.as_ref()
    }

    /// The bytes received and not yet used. Port of `HTTPRemoteClient::GetRecvBuffer`
    /// (`core:src/httpserver.h:535`).
    pub fn recv_buffer(&self) -> &[u8] {
        &self.recv_buffer
    }

    /// All bytes ever passed to [`Self::receive`]: Core's `m_total_bytes_received`
    /// (`core:src/httpserver.h:567`), the `total=` of its log line.
    pub const fn total_bytes_received(&self) -> u64 {
        self.total_bytes_received
    }

    /// Whether a request is out and unanswered: Core's `m_req_busy` (`core:src/httpserver.h:577`). The
    /// idle timeout does not apply while it is true (`core:src/httpserver.cpp:1173-1175`).
    pub const fn request_busy(&self) -> bool {
        self.req_busy
    }

    /// The `keep_alive` of the last reply: Core's `m_keep_alive` (`core:src/httpserver.h:625`). When the
    /// send buffer has been written out and this is false, Core closes the connection
    /// (`core:src/httpserver.cpp:1328-1337`).
    pub const fn keep_alive(&self) -> bool {
        self.keep_alive
    }

    /// Whether a request was refused: Core's `m_disconnect` as set by `TryReadRequest`
    /// (`core:src/httpserver.cpp:1108`, `:1120`). Core then removes the client at the end of the same
    /// loop turn (`:1179`), after one attempt to send the error reply and without waiting for anything
    /// still unsent.
    pub const fn must_disconnect(&self) -> bool {
        self.disconnect
    }

    /// Whether Core would wait for the socket to become readable, given that nothing is waiting to be
    /// sent: a request is in progress (or held, or failed), or the receive buffer is empty. Port of the
    /// event choice in `HTTPServer::GenerateWaitSockets` (`core:src/httpserver.cpp:1043-1049`). False
    /// means pipelined bytes are still in the buffer: they are parsed first and the rest of the
    /// client's data waits in the kernel.
    pub fn wants_receive(&self) -> bool {
        self.req.is_some() || self.recv_buffer.is_empty()
    }
}

/// Port of `HTTPRemoteClient::ReadRequest` (`core:src/httpserver.cpp:1222`): advances `req` through its
/// states with the bytes in `recv_buffer` and removes those it used. On an error the request is marked
/// and the buffer emptied.
fn read_request(recv_buffer: &mut Vec<u8>, req: &mut Request) -> Result<(), ParseError> {
    if recv_buffer.is_empty() {
        return Ok(());
    }

    let mut reader = LineReader::new(recv_buffer, MAX_HEADERS_SIZE);
    let result = advance(req, &mut reader);
    let consumed = reader.consumed();

    match result {
        Ok(()) => {
            // Remove the bytes read out of the buffer.
            recv_buffer.drain(..consumed.min(recv_buffer.len()));
            Ok(())
        }
        Err(error) => {
            // Don't try to read any more data for this request
            req.set_state(RequestState::Error);
            // Clear the memory allocated to this client, caller must disconnect
            *recv_buffer = Vec::new();
            Err(error)
        }
    }
}

/// The `switch` of `ReadRequest` with its fall-throughs (`core:src/httpserver.cpp:1229-1250`).
fn advance(req: &mut Request, reader: &mut LineReader<'_>) -> Result<(), ParseError> {
    if req.state() == RequestState::Init {
        if !req.load_control_data(reader)? {
            return Ok(());
        }
        req.set_state(RequestState::NeedsHeaders);
    }
    if req.state() == RequestState::NeedsHeaders {
        if !req.load_headers(reader)? {
            return Ok(());
        }
        req.set_state(RequestState::NeedsBody);
    }
    if req.state() == RequestState::NeedsBody {
        if !req.load_body(reader)? {
            return Ok(());
        }
        req.set_state(RequestState::Complete);
    }
    Ok(())
}
