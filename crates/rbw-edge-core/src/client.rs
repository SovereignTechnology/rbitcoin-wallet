//! One connected client: the socket half of Core's `class HTTPRemoteClient`
//! (`core:src/httpserver.h:492`). Its protocol half is `rbw_http::Connection`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rbw_http::{Connection, ReadOutcome, Response};

use crate::Ctx;
use crate::allow::to_string_addr_port;
use crate::dispatch::HttpRequest;
use crate::listen::{io_error_is_permanent, network_error_string};
use crate::log::Category;
use crate::pool::lock;
use crate::sendbuf::SendBuffer;

/// What the socket thread waits for on one client. Core's `Sock::Event` choice in
/// `HTTPServer::GenerateWaitSockets` (`core:src/httpserver.cpp:1022-1049`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitFor {
    /// Reply bytes are waiting: wait until the socket takes more, and read nothing.
    Send,
    /// A request is being read, or nothing is buffered: wait for bytes.
    Recv,
    /// Pipelined bytes are buffered and no request is being read: wait for neither. The buffer is
    /// parsed first, and what the client sends meanwhile stays in the kernel.
    Nothing,
}

/// The event choice itself (`core:src/httpserver.cpp:1043-1049`). `ready_to_send` is Core's
/// `ReadyToSend()`; `wants_receive` is `GetRequest() != nullptr || ReceiveBufferEmpty()`, which is
/// `rbw_http::Connection::wants_receive`.
pub(crate) const fn wait_for(ready_to_send: bool, wants_receive: bool) -> WaitFor {
    if ready_to_send {
        WaitFor::Send
    } else if wants_receive {
        WaitFor::Recv
    } else {
        WaitFor::Nothing
    }
}

/// Core's `m_send_buffer` and `m_send_ready`, which change together under `m_send_mutex`
/// (`core:src/httpserver.h:584-596`).
struct SendState {
    buffer: SendBuffer,
    /// Set when reply bytes wait behind a write that did not take everything; cleared when the buffer
    /// has been written out.
    ready: bool,
}

/// A connected client. Port of `class HTTPRemoteClient` (`core:src/httpserver.h:492`).
///
/// The socket thread owns it (in the server's list); a request that a worker holds has a weak
/// reference, so a client the socket thread dropped is closed as soon as no reply is being written to
/// it, and a reply for it is discarded (`core:src/httpserver.cpp:601-603`).
///
/// Two locks, `conn` and `send`, never held together. Core's third, `m_sock_mutex`
/// (`core:src/httpserver.h:603`), guards its socket pointer and keeps a read and a write apart; here
/// the socket lives as long as the client, only the socket thread reads from it, every write is made
/// under `send`, and a read on one thread does not disturb a write on another.
pub(crate) struct Client {
    /// Core's `m_id`.
    id: u64,
    /// Core's `m_origin`: the peer as `CService::ToStringAddrPort` prints it.
    origin: String,
    /// Core's `m_sock`, non-blocking.
    sock: TcpStream,
    ctx: Arc<Ctx>,
    /// The receive side: Core's `m_recv_buffer`, `m_req` and `m_req_busy`.
    conn: Mutex<Connection>,
    send: Mutex<SendState>,
    /// Core's `m_connection_busy` (`core:src/httpserver.h:620`).
    connection_busy: AtomicBool,
    /// Core's `m_keep_alive` (`core:src/httpserver.h:625`).
    keep_alive: AtomicBool,
    /// Core's `m_disconnect` (`core:src/httpserver.h:632`).
    disconnect: AtomicBool,
    /// Core's `m_idle_since` (`core:src/httpserver.h:637`), in whole seconds of the steady clock.
    idle_since: AtomicU64,
}

impl Client {
    /// Port of the constructor (`core:src/httpserver.h:495-496`).
    pub(crate) fn new(id: u64, addr: SocketAddr, sock: TcpStream, ctx: Arc<Ctx>) -> Self {
        Self {
            id,
            origin: to_string_addr_port(addr),
            sock,
            idle_since: AtomicU64::new(ctx.steady_seconds()),
            ctx,
            conn: Mutex::new(Connection::new()),
            send: Mutex::new(SendState {
                buffer: SendBuffer::new(),
                ready: false,
            }),
            connection_busy: AtomicBool::new(true),
            keep_alive: AtomicBool::new(false),
            disconnect: AtomicBool::new(false),
        }
    }

    /// Core's `GetOrigin` (`core:src/httpserver.h:502`).
    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    /// Core's `GetSock` (`core:src/httpserver.h:504`), for the wait-set.
    pub(crate) const fn sock(&self) -> &TcpStream {
        &self.sock
    }

    /// What to wait for on this client (see [`wait_for`]). The two locks are taken one after the
    /// other, as Core takes its own (`core:src/httpserver.cpp:1036-1042`).
    pub(crate) fn wait_for(&self) -> WaitFor {
        let ready_to_send = lock(&self.send).ready;
        wait_for(ready_to_send, lock(&self.conn).wants_receive())
    }

    /// Queues a reply and tries once to write it. Port of `HTTPRemoteClient::Send`
    /// (`core:src/httpserver.cpp:606-655`). Called on a worker thread for a handler's reply and on the
    /// socket thread for the server's own (400, 413, 404, 405, 503).
    pub(crate) fn send(&self, res: &Response, reply_body: &[u8], keep_alive: bool) {
        self.keep_alive.store(keep_alive, Ordering::Release);

        // Serialize the response headers
        let headers = res.stringify_headers();

        // Fill the send buffer with the complete serialized response headers + body
        let send_buffer_was_empty = {
            let mut send = lock(&self.send);
            let was_empty = send.buffer.is_empty();
            send.buffer.push(&headers, reply_body);
            // If the buffer already held data, the I/O thread is (or soon will be)
            // draining it, so flag that there is more data to send.
            if !was_empty {
                send.ready = true;
            }
            was_empty
        };

        self.ctx.log.debug(Category::Http, || {
            format!(
                "HTTPResponse (status code: {} size: {}) added to send buffer for client {} (id={})",
                res.status.0,
                headers.len().saturating_add(reply_body.len()),
                self.origin,
                self.id
            )
        });

        // A client that has the reply finds the lines before it in the log (`spec/07-launcher.md` LA-214).
        self.ctx.log.before_reply();

        // If the send buffer was empty before we wrote this reply, we can try an
        // optimistic send: push the data out the socket right now, instead
        // of waiting for the next iteration of the I/O loop.
        if send_buffer_was_empty {
            self.maybe_send_bytes_from_buffer();
        }

        // Signal to the I/O loop that we are ready to handle the next request.
        lock(&self.conn).reply_queued(keep_alive);
    }

    /// Reads once from the socket, at most `buf.len()` bytes (Core's 0x10000,
    /// `rbw_http::RECV_BUFFER_SIZE`). Port of `HTTPRemoteClient::Receive`
    /// (`core:src/httpserver.cpp:931-980`). Socket thread only.
    pub(crate) fn receive(&self, buf: &mut [u8]) {
        match (&self.sock).read(buf) {
            Err(error) => {
                if io_error_is_permanent(&error) {
                    self.ctx.log.debug(Category::Http, || {
                        format!(
                            "Permanent read error from {} (id={}): {}",
                            self.origin,
                            self.id,
                            network_error_string(&error)
                        )
                    });
                    self.disconnect.store(true, Ordering::Release);
                }
            }
            Ok(0) => {
                self.ctx.log.debug(Category::Http, || {
                    format!("Received EOF from {} (id={})", self.origin, self.id)
                });
                self.disconnect.store(true, Ordering::Release);
            }
            Ok(nrecv) => {
                // Reset idle timeout
                self.idle_since
                    .store(self.ctx.steady_seconds(), Ordering::Release);
                // Prevent disconnect until all requests are completely handled.
                self.connection_busy.store(true, Ordering::Release);
                // Copy data from socket buffer to client receive buffer
                let (total, buffered) = {
                    let mut conn = lock(&self.conn);
                    conn.receive(buf.get(..nrecv).unwrap_or_default());
                    (conn.total_bytes_received(), conn.recv_buffer().len())
                };
                self.ctx.log.debug(Category::Http, || {
                    format!(
                        "Received {nrecv} bytes from {} (id={}): total={total} buffered={buffered}",
                        self.origin, self.id
                    )
                });
            }
        }
    }

    /// Takes one complete request out of the receive buffer, or answers a request that cannot be
    /// read. Port of `HTTPRemoteClient::TryReadRequest` (`core:src/httpserver.cpp:1085-1148`). Socket
    /// thread only.
    ///
    /// A refused request (400 or 413) is answered as Core answers it: the reply is queued, written
    /// with one attempt if nothing was waiting before it, and the client is flagged, so the socket
    /// thread drops it at the end of the same turn whether or not the reply, or an earlier one, went
    /// out (`core:src/httpserver.cpp:1107-1108`, `:1119-1120`, `:1177-1179`).
    pub(crate) fn try_read_request(client: &Arc<Self>) -> Option<HttpRequest> {
        // While this is not busy, only this thread changes the send buffer, so the length read here
        // is the one Core reads under its lock at `core:src/httpserver.cpp:1131-1133`.
        let buffer_used = lock(&client.send).buffer.len();
        let outcome = lock(&client.conn).try_read_request(buffer_used, client.ctx.unix_time());
        match outcome {
            ReadOutcome::Complete(request) => {
                client.ctx.log.debug(Category::Http, || {
                    [
                        b"Received a ".as_slice(),
                        request.method().as_str().as_bytes(),
                        b" request for ",
                        request.uri(),
                        format!(" from {} (id={})", client.origin, client.id).as_bytes(),
                    ]
                    .concat()
                });
                Some(HttpRequest::new(
                    request,
                    Arc::downgrade(client),
                    Arc::clone(&client.ctx),
                ))
            }
            ReadOutcome::Rejected(rejection) => {
                client.ctx.log.debug(Category::Http, || {
                    let what = if rejection.error.is_content_too_large() {
                        "HTTP request body too large from client"
                    } else {
                        "Error reading HTTP request from client"
                    };
                    format!(
                        "{what} {} (id={}): {}",
                        client.origin,
                        client.id,
                        rejection.error.what()
                    )
                });
                client.send(&rejection.reply.response, b"", rejection.reply.keep_alive);
                client.disconnect.store(true, Ordering::Release);
                None
            }
            ReadOutcome::Busy
            | ReadOutcome::Incomplete
            | ReadOutcome::Held
            | ReadOutcome::Failed => None,
        }
    }

    /// Writes as much of the send buffer as the socket takes now. False when the client is finished
    /// and must not be read from. Port of `HTTPRemoteClient::MaybeSendBytesFromBuffer`
    /// (`core:src/httpserver.cpp:1265-1349`). Core passes `MSG_NOSIGNAL | MSG_DONTWAIT` (`:1278`): the
    /// standard library's write passes the first, and the socket is non-blocking.
    pub(crate) fn maybe_send_bytes_from_buffer(&self) -> bool {
        // Send as much data from this client's buffer as we can
        let mut send = lock(&self.send);
        if send.buffer.is_empty() {
            return true;
        }
        let bytes_sent = match (&self.sock).write(send.buffer.unsent()) {
            Ok(bytes_sent) => bytes_sent,
            Err(error) if !io_error_is_permanent(&error) => {
                // The error can be safely ignored, try the send again on the next I/O loop.
                send.ready = true;
                self.connection_busy.store(true, Ordering::Release);
                return true;
            }
            Err(error) => {
                // Unrecoverable error, log and disconnect client.
                self.ctx.log.debug(Category::Http, || {
                    format!(
                        "Error sending HTTP response data to client {} (id={}): {}",
                        self.origin,
                        self.id,
                        network_error_string(&error)
                    )
                });
                send.ready = false;
                self.disconnect.store(true, Ordering::Release);
                // Do not attempt to read from this client.
                return false;
            }
        };

        // Successful send, remove sent bytes from our local buffer.
        send.buffer.consume(bytes_sent);
        self.ctx.log.debug(Category::Http, || {
            format!(
                "Sent {bytes_sent} bytes to client {} (id={})",
                self.origin, self.id
            )
        });

        if send.buffer.is_empty() {
            send.ready = false;
            self.connection_busy.store(false, Ordering::Release);
            // Our work is done here
            if !self.keep_alive.load(Ordering::Acquire) {
                self.disconnect.store(true, Ordering::Release);
                // Do not attempt to read from this client.
                return false;
            }
        } else {
            // The send buffer isn't flushed yet, try to push more on the next loop.
            send.ready = true;
            self.connection_busy.store(true, Ordering::Release);
        }

        // Finally, reset idle timeout
        self.idle_since
            .store(self.ctx.steady_seconds(), Ordering::Release);
        true
    }

    /// Whether the socket thread drops this client now. Port of `HTTPRemoteClient::MaybeDisconnect`
    /// (`core:src/httpserver.cpp:1165-1211`). `now` and the client's idle time are whole seconds, as in
    /// Core, so an idle client goes between `rpcservertimeout` and one second more after its last
    /// byte. A client whose request is with a worker is never idle.
    pub(crate) fn maybe_disconnect(
        &self,
        now: u64,
        rpcservertimeout: u64,
        disconnect_all: bool,
    ) -> bool {
        let is_idle = rpcservertimeout > 0
            && now.saturating_sub(self.idle_since.load(Ordering::Acquire)) > rpcservertimeout
            && !lock(&self.conn).request_busy();

        // Disconnect this client due to error, end of communication, or idle timeout.
        // May drop unsent data if we are closing due to error.
        if self.disconnect.load(Ordering::Acquire) || is_idle {
            if is_idle {
                self.ctx.log.debug(Category::Http, || {
                    format!("HTTP client idle timeout {} (id={})", self.origin, self.id)
                });
            }
        } else if disconnect_all {
            // The server is shutting down and disconnects all clients,
            // unless we still have data for this client.
            if self.connection_busy.load(Ordering::Acquire) {
                return false;
            }
        } else {
            // No reason to disconnect.
            return false;
        }
        self.ctx.log.debug(Category::Http, || {
            format!("Disconnecting HTTP client {} (id={})", self.origin, self.id)
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `core:src/httpserver.cpp:1043-1049`, on the states of a real `rbw_http::Connection`.
    #[test]
    fn the_wait_set_follows_the_connection() {
        let mut conn = Connection::new();
        // A new connection: nothing buffered, wait for bytes.
        assert_eq!(wait_for(false, conn.wants_receive()), WaitFor::Recv);

        // Half a request: it is in progress, wait for the rest.
        conn.receive(b"GET / HTTP/1.1\r\nHost: x\r\n");
        assert_eq!(conn.try_read_request(0, 0), ReadOutcome::Incomplete);
        assert_eq!(wait_for(false, conn.wants_receive()), WaitFor::Recv);

        // The rest and a second request behind it: the first is handed out, and while it is
        // unanswered the leftover bytes mean "wait for nothing".
        conn.receive(b"\r\nGET /2 HTTP/1.1\r\n\r\n");
        assert!(matches!(
            conn.try_read_request(0, 0),
            ReadOutcome::Complete(_)
        ));
        assert!(!conn.recv_buffer().is_empty());
        assert_eq!(wait_for(false, conn.wants_receive()), WaitFor::Nothing);
        assert_eq!(conn.try_read_request(0, 0), ReadOutcome::Busy);

        // The reply did not go out in one write: wait to send, whatever the receive side says.
        assert_eq!(wait_for(true, conn.wants_receive()), WaitFor::Send);
        assert_eq!(wait_for(true, true), WaitFor::Send);

        // Reply queued and written: the second request is taken, the buffer is empty, wait for bytes.
        conn.reply_queued(true);
        assert!(matches!(
            conn.try_read_request(0, 0),
            ReadOutcome::Complete(_)
        ));
        assert_eq!(wait_for(false, conn.wants_receive()), WaitFor::Recv);
    }

    /// `core:src/httpserver.cpp:1131-1134` with `:1023-1028`: a complete request held back by a full
    /// send buffer stays with the connection; the socket is then waited on for sending only.
    #[test]
    fn a_held_request_waits_for_the_send_buffer() {
        let mut conn = Connection::new();
        conn.receive(b"GET / HTTP/1.1\r\n\r\n");
        let over = usize::try_from(rbw_http::MAX_BODY_SIZE).unwrap() + 1;
        assert_eq!(conn.try_read_request(over, 0), ReadOutcome::Held);
        assert!(!conn.request_busy());
        assert_eq!(wait_for(true, conn.wants_receive()), WaitFor::Send);
        // At the limit exactly it is handed out.
        assert!(matches!(
            conn.try_read_request(over - 1, 0),
            ReadOutcome::Complete(_)
        ));
    }
}
