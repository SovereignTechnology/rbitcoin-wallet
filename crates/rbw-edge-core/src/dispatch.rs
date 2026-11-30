//! From a parsed request to a handler on a worker thread: Core's `MaybeDispatchRequestToWorker`,
//! `RejectRequest` and `RegisterHTTPHandler` (`core:src/httpserver.cpp:136-206`, `:241-246`), and the
//! request as a handler sees it.

use std::net::SocketAddr;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Weak};

use rbw_http::{Request, RequestMethod, StatusCode};

use crate::Ctx;
use crate::client::Client;
use crate::log::{Category, Log};
use crate::pool::ThreadPool;

/// A request and the way to answer it. Port of `class HTTPRequest` (`core:src/httpserver.h:154`) as
/// the code behind the server uses it: the parsed request, a weak reference to its client, and
/// `WriteHeader` and `WriteReply`.
///
/// A handler gets it on a worker thread and answers with [`Self::write_reply`], from that thread,
/// before it returns. The reply is queued on the client and written at once if nothing waits before
/// it (`core:src/httpserver.cpp:645-651`); if the client is gone meanwhile it is dropped
/// (`core:src/httpserver.cpp:601-603`).
pub struct HttpRequest {
    request: Request,
    client: Weak<Client>,
    ctx: Arc<Ctx>,
    replied: bool,
}

impl HttpRequest {
    pub(crate) const fn new(request: Request, client: Weak<Client>, ctx: Arc<Ctx>) -> Self {
        Self {
            request,
            client,
            ctx,
            replied: false,
        }
    }

    /// The parsed request: method, target, version, headers, body, query parameters
    /// (`core:src/httpserver.h:181-193`).
    pub const fn request(&self) -> &Request {
        &self.request
    }

    /// Core's `GetRequestMethod` (`core:src/httpserver.h:188`).
    pub const fn method(&self) -> RequestMethod {
        self.request.method()
    }

    /// Core's `GetURI` (`core:src/httpserver.h:186`): the request-target as received, bytes.
    pub fn uri(&self) -> &[u8] {
        self.request.uri()
    }

    /// Core's `GetHeader` (`core:src/httpserver.cpp:698`): the first request header of that name, in
    /// any case.
    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        self.request.header(name)
    }

    /// Core's `ReadBody` (`core:src/httpserver.h:191`), without the copy.
    pub fn body(&self) -> &[u8] {
        self.request.body()
    }

    /// Takes the body out, so that a handler can own up to 32 MiB without a copy.
    pub fn take_body(&mut self) -> Vec<u8> {
        self.request.take_body()
    }

    /// The peer as Core prints it, `1.2.3.4:5678` or `[::1]:5678`: `GetPeer().ToStringAddrPort()`
    /// (`core:src/httpserver.cpp:657-664`). For a client that is gone Core prints an empty address,
    /// `[::]:0`, and so does this.
    pub fn peer(&self) -> String {
        self.client.upgrade().map_or_else(
            || SocketAddr::from(([0u16; 8], 0)).to_string(),
            |client| client.origin().to_owned(),
        )
    }

    /// The process's log, for the handler's own lines (Core's `LogDebug(BCLog::RPC, ...)` and
    /// warnings). Never pass a request body, a header value or a credential to it.
    pub fn log(&self) -> &Log {
        &self.ctx.log
    }

    /// Core's `WriteHeader` (`core:src/httpserver.cpp:703`): adds a header to the reply. Nothing is
    /// checked or replaced: never put bytes of the request into one.
    pub fn write_header(&mut self, name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.request.write_header(name, value);
    }

    /// Core's `WriteReply` (`core:src/httpserver.cpp:535-604`): builds the reply's head from the
    /// request (version, `Date`, `Content-Length`, the `Connection` rules) and hands head and body to
    /// the client. Whether the connection stays open afterwards depends on the request alone.
    ///
    /// One request has one reply: a second call does nothing. In Core it would put a second reply on
    /// the connection.
    pub fn write_reply(&mut self, status: StatusCode, reply_body: &[u8]) {
        if self.replied {
            return;
        }
        self.replied = true;
        let reply = self
            .request
            .write_reply(status, reply_body.len(), self.ctx.unix_time());
        if let Some(client) = self.client.upgrade() {
            client.send(&reply.response, reply_body, reply.keep_alive);
        }
    }

    /// Core's `WriteNoStoreErrorReply` (`core:src/httpserver.cpp:130-134`): the form of every reply
    /// the server makes itself.
    pub(crate) fn write_no_store_error_reply(&mut self, status: StatusCode, reply_body: &[u8]) {
        self.write_header("Cache-Control", "no-store");
        self.write_reply(status, reply_body);
    }
}

/// A handler's failure: the `what()` of the `std::exception` a Core handler throws
/// (`core:src/httpserver.cpp:177-179`). The text is logged and is the body of the 500 reply, so it
/// must hold nothing of the request and no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandlerError(pub String);

/// Code that answers the requests under one path. Port of `HTTPRequestHandler`
/// (`core:src/httpserver.h:60`): `fn(HTTPRequest* req, const std::string& path)`.
///
/// `handle` runs on one of the `-rpcthreads` worker threads, one request of a connection at a time,
/// and may block. `path` is the request-target after the registered prefix. It answers with
/// [`HttpRequest::write_reply`] before it returns. Three ways of not doing so all end in Core's 500
/// with the headers `Connection: close` and `Cache-Control: no-store`
/// (`core:src/httpserver.cpp:172-188`), after which the connection stays open unless the request
/// asked otherwise:
///
/// * `Err(HandlerError)`: Core's `catch (const std::exception&)`. The text is the reply's body.
/// * a panic: Core's `catch (...)`. The body is `unknown error`; the panic's own message goes nowhere
///   near the client.
/// * `Ok(())` without a reply: not possible to tell apart from a hang in Core. Answered like a panic,
///   so that the client is never left waiting.
pub trait Handler: Send + Sync {
    /// Answers one request.
    fn handle(&self, req: &mut HttpRequest, path: &[u8]) -> Result<(), HandlerError>;
}

impl<F> Handler for F
where
    F: Fn(&mut HttpRequest, &[u8]) -> Result<(), HandlerError> + Send + Sync,
{
    fn handle(&self, req: &mut HttpRequest, path: &[u8]) -> Result<(), HandlerError> {
        self(req, path)
    }
}

/// Core's `struct HTTPPathHandler` (`core:src/httpserver.cpp:56-65`).
struct PathHandler {
    prefix: Vec<u8>,
    exact_match: bool,
    handler: Arc<dyn Handler>,
}

/// The handlers by path, in the order they were registered. Port of `pathHandlers`
/// (`core:src/httpserver.cpp:72`). Core guards it with a mutex because handlers come and go while it
/// runs; here the list is complete before the first connection is accepted and never changes.
#[derive(Default)]
pub struct Handlers {
    list: Vec<PathHandler>,
}

impl Handlers {
    /// Port of `RegisterHTTPHandler` (`core:src/httpserver.cpp:241-246`). With `exact_match` the
    /// request-target must equal `prefix`; without, it must start with it. The first registered
    /// handler that matches is used (`core:src/httpserver.h:62-65`).
    pub fn register(
        &mut self,
        prefix: impl Into<Vec<u8>>,
        exact_match: bool,
        handler: impl Handler + 'static,
    ) {
        self.list.push(PathHandler {
            prefix: prefix.into(),
            exact_match,
            handler: Arc::new(handler),
        });
    }

    /// Core's line for each registration (`core:src/httpserver.cpp:243`).
    pub(crate) fn log_registrations(&self, log: &Log) {
        for entry in &self.list {
            log.debug(Category::Http, || {
                [
                    b"Registering HTTP handler for ".as_slice(),
                    &entry.prefix,
                    format!(" (exactmatch {})", u8::from(entry.exact_match)).as_bytes(),
                ]
                .concat()
            });
        }
    }

    /// The handler for a request-target and the rest of the target behind its prefix
    /// (`core:src/httpserver.cpp:146-162`).
    fn find(&self, uri: &[u8]) -> Option<(Arc<dyn Handler>, Vec<u8>)> {
        self.list.iter().find_map(|entry| {
            let path = if entry.exact_match {
                (uri == entry.prefix).then_some(&[][..])
            } else {
                uri.strip_prefix(entry.prefix.as_slice())
            };
            path.map(|path| (Arc::clone(&entry.handler), path.to_vec()))
        })
    }
}

/// One request on its way to a worker: Core's `item` closure (`core:src/httpserver.cpp:172-188`).
pub(crate) struct WorkItem {
    req: HttpRequest,
    in_path: Vec<u8>,
    handler: Arc<dyn Handler>,
}

impl WorkItem {
    /// Runs the handler and makes sure the request is answered (`core:src/httpserver.cpp:172-188`).
    /// Never panics: this is the body of a worker thread.
    pub(crate) fn run(mut self) {
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
            self.handler.handle(&mut self.req, &self.in_path)
        }));
        let log = &self.req.ctx.log;
        let err_msg = match outcome {
            Ok(Ok(())) if self.req.replied => return,
            Ok(Err(HandlerError(what))) => {
                log.warning(
                    [
                        b"Unexpected error while processing request for '".as_slice(),
                        self.req.uri(),
                        format!("'. Error msg: '{what}'").as_bytes(),
                    ]
                    .concat(),
                );
                what
            }
            Ok(Ok(())) | Err(_) => {
                log.warning(
                    [
                        b"Unknown error while processing request for '".as_slice(),
                        self.req.uri(),
                        b"'",
                    ]
                    .concat(),
                );
                "unknown error".to_owned()
            }
        };
        // Reply so the client doesn't hang waiting for the response.
        self.req.write_header("Connection", "close");
        self.req
            .write_no_store_error_reply(StatusCode::INTERNAL_SERVER_ERROR, err_msg.as_bytes());
    }
}

/// What `HTTPServer::m_request_dispatcher` is made of while the server runs: the handlers, the
/// workers and the queue bound.
pub(crate) struct Dispatcher {
    handlers: Handlers,
    /// Core's `g_threadpool_http` (`core:src/httpserver.cpp:75`).
    pub(crate) pool: ThreadPool<WorkItem>,
    /// Core's `g_max_queue_depth` (`core:src/httpserver.cpp:76`, `:1391`): `-rpcworkqueue`.
    max_queue_depth: usize,
}

impl Dispatcher {
    pub(crate) fn new(handlers: Handlers, max_queue_depth: usize) -> Self {
        Self {
            handlers,
            pool: ThreadPool::new("http", WorkItem::run),
            max_queue_depth,
        }
    }

    /// Port of `MaybeDispatchRequestToWorker` (`core:src/httpserver.cpp:136-200`). Socket thread only.
    ///
    /// An unknown method is 405 and an unregistered path 404, both answered here without a worker. A
    /// request for a handler is refused with 503 when `-rpcworkqueue` requests already wait for a
    /// worker; requests being run are not counted (`core:src/httpserver.cpp:166`,
    /// `core:src/util/threadpool.h:274`).
    pub(crate) fn maybe_dispatch_request_to_worker(&self, mut hreq: HttpRequest) {
        let log = &hreq.ctx.log;
        // Early reject unknown HTTP methods
        if hreq.method() == RequestMethod::Unknown {
            log.debug(Category::Http, || {
                format!(
                    "HTTP request from {} rejected: Unknown HTTP request method",
                    hreq.peer()
                )
            });
            hreq.write_no_store_error_reply(StatusCode::BAD_METHOD, b"");
            return;
        }

        // Find registered handler for prefix
        let Some((handler, in_path)) = self.handlers.find(hreq.uri()) else {
            hreq.write_no_store_error_reply(StatusCode::NOT_FOUND, b"");
            return;
        };

        // Dispatch to worker thread
        if self.pool.work_queue_size() >= self.max_queue_depth {
            log.warning(
                "Request rejected because http work queue depth exceeded, it can be increased with the -rpcworkqueue= setting",
            );
            hreq.write_no_store_error_reply(
                StatusCode::SERVICE_UNAVAILABLE,
                b"Work queue depth exceeded",
            );
            return;
        }

        let item = WorkItem {
            req: hreq,
            in_path,
            handler,
        };
        if let Err((error, mut item)) = self.pool.submit(item) {
            // Both SubmitError::Inactive and SubmitError::Interrupted mean shutdown
            item.req.ctx.log.warning(format!(
                "HTTP request rejected during server shutdown: '{error}'"
            ));
            item.req.write_no_store_error_reply(
                StatusCode::SERVICE_UNAVAILABLE,
                b"Request rejected during server shutdown",
            );
        }
    }
}

/// Port of `RejectRequest` (`core:src/httpserver.cpp:202-206`): the answer to every request read
/// after shutdown began.
pub(crate) fn reject_request(mut hreq: HttpRequest) {
    hreq.ctx
        .log
        .debug(Category::Http, || "Rejecting request while shutting down");
    hreq.write_no_store_error_reply(StatusCode::SERVICE_UNAVAILABLE, b"");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: &mut HttpRequest, _: &[u8]) -> Result<(), HandlerError> {
        Ok(())
    }

    fn handlers() -> Handlers {
        let mut handlers = Handlers::default();
        handlers.register("/", true, none);
        handlers.register("/wallet/", false, none);
        handlers.register("/wallet/first", false, none);
        handlers
    }

    /// `core:src/httpserver.cpp:152-161`: exact or prefix, and the rest of the target is the path.
    #[test]
    fn a_target_is_matched_exactly_or_by_prefix() {
        let handlers = handlers();
        let path = |uri: &[u8]| handlers.find(uri).map(|(_, path)| path);
        assert_eq!(path(b"/"), Some(Vec::new()));
        assert_eq!(path(b"/wallet/"), Some(Vec::new()));
        assert_eq!(path(b"/wallet/w1?x=1"), Some(b"w1?x=1".to_vec()));
        for unknown in [
            &b""[..],
            b"//",
            b"/?x",
            b"/wallet",
            b"/Wallet/w",
            b"http://h/",
        ] {
            assert_eq!(path(unknown), None, "{unknown:?}");
        }
    }

    /// `core:src/httpserver.h:62-65`: the first registered handler that matches is used.
    #[test]
    fn the_first_registration_wins() {
        let handlers = handlers();
        let (_, path) = handlers.find(b"/wallet/first/x").unwrap();
        assert_eq!(path, b"first/x");
    }
}
