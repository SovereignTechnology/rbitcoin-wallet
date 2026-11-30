//! The server: Core's `class HTTPServer` (`core:src/httpserver.h:230`) with its socket thread, and
//! `InitHTTPServer`, `StartHTTPServer`, `InterruptHTTPServer` and `StopHTTPServer`
//! (`core:src/httpserver.cpp:1351-1450`).

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::panic::{self, AssertUnwindSafe};
use std::process;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rbw_http::RECV_BUFFER_SIZE;
use rbw_ipc::EdgeConfig;
use rustix::event::{PollFd, PollFlags, Timespec, poll};

use crate::Ctx;
use crate::allow::{AllowList, to_string_addr_port};
use crate::client::{Client, WaitFor};
use crate::dispatch::{Dispatcher, Handlers, reject_request};
use crate::listen::{bind_all, network_error_string};
use crate::log::{Category, own_error};
use crate::pool::lock;

/// How long the socket thread waits for socket events before it looks at its clients again, and how
/// long the stopping thread sleeps between looks at the connection count. Core's `SELECT_TIMEOUT`
/// (`core:src/httpserver.cpp:47`) and the `50ms` of `core:src/httpserver.cpp:1438`.
///
/// This tick is all the waking Core's socket thread has: a reply is written by the thread that made
/// it (`core:src/httpserver.cpp:645-651`), and what is left for the socket thread (the rest of a
/// large reply, the next pipelined request, closing after a reply that ends the connection) it finds
/// at its next turn, at most this much later.
const SELECT_TIMEOUT: Duration = Duration::from_millis(50);

/// [`SELECT_TIMEOUT`] for `poll`.
const SELECT_TIMEOUT_SPEC: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 50_000_000,
};

/// A flag that ends a thread's loop and its sleep. Port of `CThreadInterrupt`
/// (`core:src/util/threadinterrupt.cpp:10-40`).
#[derive(Default)]
struct ThreadInterrupt {
    flag: AtomicBool,
    mutex: Mutex<()>,
    cond: Condvar,
}

impl ThreadInterrupt {
    fn interrupted(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    fn interrupt(&self) {
        {
            let _guard = lock(&self.mutex);
            self.flag.store(true, Ordering::Release);
        }
        self.cond.notify_all();
    }

    fn sleep_for(&self, time: Duration) {
        let guard = lock(&self.mutex);
        let _ = self
            .cond
            .wait_timeout_while(guard, time, |_| !self.interrupted())
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// Whether the listening sockets are in the wait-set this turn. Core's rule is the first test: at
/// the connection cap they are left out, so that further clients wait in the kernel's queue and are
/// not accepted and closed (`core:src/httpserver.cpp:1008-1016`). The other two keep the loop from
/// spinning where Core's can: once accepting has stopped for shutdown Core still waits on its
/// listeners and never accepts (`core:src/httpserver.cpp:984`), and after an `accept` that failed
/// with the connection still queued (out of descriptors) it would wait on them again at once; here
/// they are left out for good in the first case and for one turn in the second.
const fn listeners_wanted(
    connections: usize,
    max_connections: usize,
    stop_accepting: bool,
    accept_failed: bool,
) -> bool {
    connections < max_connections && !stop_accepting && !accept_failed
}

/// The state shared by the socket thread and the thread that starts and stops the server.
struct Shared {
    ctx: Arc<Ctx>,
    /// Core's `m_allow_subnets`.
    allow: AllowList,
    /// Core's `m_rpcmaxconnections` (`core:src/httpserver.cpp:1361`).
    max_connections: usize,
    /// Core's `m_rpcservertimeout` in seconds; 0 turns the idle timeout off
    /// (`core:src/httpserver.cpp:1360`, `:1173`).
    server_timeout: u64,
    dispatcher: Dispatcher,
    /// Core's `m_request_dispatcher` under `m_request_dispatcher_mutex`
    /// (`core:src/httpserver.h:410-411`): false is `MaybeDispatchRequestToWorker`, true is
    /// `RejectRequest`. Held while a request is dispatched, so that the switch to rejecting waits for
    /// a dispatch in progress. A client's locks and the pool's are taken under it, never it under
    /// them.
    rejecting: Mutex<bool>,
    /// Core's `m_stop_accepting`.
    stop_accepting: AtomicBool,
    /// Core's `m_disconnect_all_clients`.
    disconnect_all: AtomicBool,
    /// Core's `m_connected_size`.
    connected_size: AtomicUsize,
    /// Core's `m_interrupt_net`.
    interrupt: ThreadInterrupt,
}

/// What only the socket thread touches: Core's `m_listen`, `m_connected` and `m_next_id`.
struct SocketThread {
    shared: Arc<Shared>,
    listeners: Vec<TcpListener>,
    connected: Vec<Arc<Client>>,
    next_id: u64,
    /// See [`listeners_wanted`].
    accept_failed: bool,
    /// The buffer of one read: Core's `char buf[0x10000]` (`core:src/httpserver.cpp:933`).
    recv_buf: Vec<u8>,
}

impl SocketThread {
    /// Port of `HTTPServer::ThreadSocketHandler` (`core:src/httpserver.cpp:1059-1083`). Returns the
    /// thread's state when the server is interrupted: the listeners, and the clients that are still
    /// connected.
    fn run(mut self) -> Self {
        while !self.shared.interrupt.interrupted() {
            let (listeners, clients) = self.wait();
            // Service (send/receive) each of the already connected sockets.
            self.socket_handler_connected(&clients);
            // Accept new connections from listening sockets.
            self.socket_handler_listening(&listeners);
            // Disconnect any clients that have been flagged.
            self.disconnect_clients();
        }
        self
    }

    /// Port of `HTTPServer::GenerateWaitSockets` (`core:src/httpserver.cpp:1004-1056`) and the wait
    /// itself (`core:src/httpserver.cpp:1066-1072`, `Sock::WaitMany`, `core:src/util/sock.cpp:164`).
    /// Returns what occurred on each listener and on each client, in their order; all empty when
    /// nothing was waited on or the wait failed, after sleeping one tick, as Core does.
    fn wait(&mut self) -> (Vec<PollFlags>, Vec<PollFlags>) {
        let listening = listeners_wanted(
            self.connected.len(),
            self.shared.max_connections,
            self.shared.stop_accepting.load(Ordering::Acquire),
            self.accept_failed,
        );
        self.accept_failed = false;

        let mut fds = Vec::with_capacity(self.listeners.len().saturating_add(self.connected.len()));
        if listening {
            fds.extend(
                self.listeners
                    .iter()
                    .map(|listener| PollFd::new(listener, PollFlags::IN)),
            );
        }
        fds.extend(self.connected.iter().map(|client| {
            let events = match client.wait_for() {
                WaitFor::Send => PollFlags::OUT,
                WaitFor::Recv => PollFlags::IN,
                WaitFor::Nothing => PollFlags::empty(),
            };
            PollFd::new(client.sock(), events)
        }));

        if fds.is_empty() || poll(&mut fds, Some(&SELECT_TIMEOUT_SPEC)).is_err() {
            drop(fds);
            self.shared.interrupt.sleep_for(SELECT_TIMEOUT);
            return (
                vec![PollFlags::empty(); self.listeners.len()],
                vec![PollFlags::empty(); self.connected.len()],
            );
        }
        let mut occurred = fds.iter().map(PollFd::revents);
        let listeners = if listening {
            occurred.by_ref().take(self.listeners.len()).collect()
        } else {
            vec![PollFlags::empty(); self.listeners.len()]
        };
        (listeners, occurred.collect())
    }

    /// Port of `HTTPServer::SocketHandlerConnected` (`core:src/httpserver.cpp:890-929`): for every
    /// client, in this order, send what is queued if the socket takes it, read once if there is
    /// something to read, and try once to take a request out of what was read so far. Core walks its
    /// clients in the order of a hash map; here it is the order they connected in.
    fn socket_handler_connected(&mut self, occurred: &[PollFlags]) {
        let shared = &self.shared;
        for (client, occurred) in self.connected.iter().zip(occurred) {
            if shared.interrupt.interrupted() {
                return;
            }
            let send_ready = occurred.contains(PollFlags::OUT);
            let mut recv_ready = occurred.contains(PollFlags::IN);
            let err_ready = occurred.intersects(PollFlags::ERR | PollFlags::HUP);

            // Try to send as much data as is ready for this client.
            // If there's an error we can skip the receive phase for this client
            // because we need to disconnect.
            if send_ready && !client.maybe_send_bytes_from_buffer() {
                recv_ready = false;
            }
            if recv_ready || err_ready {
                client.receive(&mut self.recv_buf);
            }
            // Process as much received data as we can.
            // This executes for every client whether or not reading or writing
            // took place because it also (might) parse a request we have already
            // received and pass it to a worker thread.
            if let Some(request) = Client::try_read_request(client) {
                let rejecting = lock(&shared.rejecting);
                if *rejecting {
                    reject_request(request);
                } else {
                    shared.dispatcher.maybe_dispatch_request_to_worker(request);
                }
            }
        }
    }

    /// Port of `HTTPServer::SocketHandlerListening` (`core:src/httpserver.cpp:982-1002`): from every
    /// listener that is ready, connections are accepted until the cap is reached, the kernel's queue
    /// is empty, or one is refused.
    fn socket_handler_listening(&mut self, occurred: &[PollFlags]) {
        let shared = &self.shared;
        if shared.stop_accepting.load(Ordering::Acquire) {
            return;
        }
        for (listener, occurred) in self.listeners.iter().zip(occurred) {
            if shared.interrupt.interrupted() {
                return;
            }
            if !occurred.contains(PollFlags::IN) {
                continue;
            }
            // Drain all pending connections from this socket up to the limit.
            while self.connected.len() < shared.max_connections {
                let Some((sock, addr)) =
                    accept_connection(shared, listener, &mut self.accept_failed)
                else {
                    break;
                };
                if let Some(client) = new_sock_accepted(shared, sock, addr, self.next_id) {
                    self.next_id = self.next_id.wrapping_add(1);
                    self.connected.push(client);
                }
            }
        }
    }

    /// Port of `HTTPServer::DisconnectClients` (`core:src/httpserver.cpp:1150-1163`). Dropping a
    /// client here closes its socket, unless a worker is writing its reply at this moment, which then
    /// closes it.
    fn disconnect_clients(&mut self) {
        let shared = &self.shared;
        let now = shared.ctx.steady_seconds();
        let disconnect_all = shared.disconnect_all.load(Ordering::Acquire);
        let before = self.connected.len();
        self.connected
            .retain(|client| !client.maybe_disconnect(now, shared.server_timeout, disconnect_all));
        let erased = before.saturating_sub(self.connected.len());
        if erased > 0 {
            // Report back to the main thread
            shared.connected_size.fetch_sub(erased, Ordering::Release);
        }
    }
}

/// Port of `HTTPServer::AcceptConnection` (`core:src/httpserver.cpp:820-856`): one connection from
/// the kernel's queue, or `None` when the queue is empty, `accept` failed, or the peer is not on the
/// allow list. A peer that is not allowed has its socket closed here with nothing read from it and
/// nothing written to it (`core:src/test/httpserver_tests.cpp:1063-1106`).
fn accept_connection(
    shared: &Shared,
    listener: &TcpListener,
    accept_failed: &mut bool,
) -> Option<(TcpStream, SocketAddr)> {
    let log = &shared.ctx.log;
    let (sock, addr) = match listener.accept() {
        Ok(accepted) => accepted,
        Err(error) => {
            if error.kind() != io::ErrorKind::WouldBlock {
                log.debug(Category::Http, || {
                    format!(
                        "Cannot accept new connection: {}",
                        network_error_string(&error)
                    )
                });
                *accept_failed = error.kind() != io::ErrorKind::ConnectionAborted;
            }
            return None;
        }
    };
    // Early address-based allow check
    if !shared.allow.client_allowed(addr.ip()) {
        log.debug(Category::Http, || {
            format!(
                "Connection from {} rejected: Client network is not allowed HTTP access",
                to_string_addr_port(addr)
            )
        });
        // Socket destroyed, connection aborted
        return None;
    }
    Some((sock, addr))
}

/// Port of `HTTPServer::NewSockAccepted` (`core:src/httpserver.cpp:863-888`): socket options, an id,
/// a client. Core reads and writes with `MSG_DONTWAIT` (`core:src/httpserver.cpp:937`, `:1278`); here
/// the socket is made non-blocking instead, and one that refuses is dropped, because a read that
/// blocks would stop the socket thread.
fn new_sock_accepted(
    shared: &Shared,
    sock: TcpStream,
    addr: SocketAddr,
    id: u64,
) -> Option<Arc<Client>> {
    let log = &shared.ctx.log;
    if let Err(error) = sock.set_nonblocking(true) {
        log.debug(Category::Http, || {
            format!(
                "connection from {} dropped: cannot make the socket non-blocking: {}",
                to_string_addr_port(addr),
                network_error_string(&error)
            )
        });
        return None;
    }
    // According to the internet TCP_NODELAY is not carried into accepted sockets
    // on all platforms.  Set it again here just to be sure.
    if sock.set_nodelay(true).is_err() {
        log.debug(Category::Http, || {
            format!(
                "connection from {}: unable to set TCP_NODELAY, continuing anyway",
                to_string_addr_port(addr)
            )
        });
    }
    let client = Arc::new(Client::new(id, addr, sock, Arc::clone(&shared.ctx)));
    // Report back to the main thread
    shared.connected_size.fetch_add(1, Ordering::Release);
    log.debug(Category::Http, || {
        format!(
            "HTTP Connection accepted from {} (id={id})",
            client.origin()
        )
    });
    Some(client)
}

/// The HTTP server from the outside: Core's free functions over `g_http_server` and
/// `g_threadpool_http`.
pub(crate) struct Server {
    shared: Arc<Shared>,
    /// `-rpcthreads` (`core:src/httpserver.cpp:1399`).
    rpc_threads: usize,
    /// The socket thread's state before [`Self::start`].
    idle: Option<SocketThread>,
    /// The socket thread: Core's `m_thread_socket_handler`.
    thread: Option<JoinHandle<SocketThread>>,
}

impl Server {
    /// Port of `InitHTTPServer` (`core:src/httpserver.cpp:1351-1395`), followed by the registration
    /// of the handlers, which Core does between it and `StartHTTPServer`
    /// (`core:src/init.cpp:781-789`): `start_http_rpc` registers the JSON-RPC handler, then the
    /// hooks register theirs. `None` when no address could be bound; Core's error for it is
    /// logged here. On success the second value is the addresses that are bound, with the kernel's
    /// port where 0 was asked.
    pub(crate) fn init(
        config: &EdgeConfig,
        ctx: &Arc<Ctx>,
        start_http_rpc: impl FnOnce(&mut Handlers),
    ) -> Option<(Self, Vec<SocketAddr>)> {
        let log = &ctx.log;
        let allow = AllowList::new(&config.allow);
        log.debug(Category::Http, || {
            format!("Allowing HTTP connections from: {}", allow.describe())
        });

        // Bind HTTP server to specified addresses
        let listeners = bind_all(&config.binds, &config.client_name, log);
        if listeners.is_empty() {
            log.error("Unable to bind any endpoint for RPC server");
            return None;
        }
        let bound = listeners
            .iter()
            .filter_map(|listener| listener.local_addr().ok())
            .collect();
        log.debug(Category::Http, || "Initialized HTTP server");

        // The launcher clamps the limits as Core does (`std::max(..., 1)`, `:1361`, `:1391`,
        // `:1399`); a zero here would stop the server from serving, so they are clamped again.
        let limits = config.limits;
        let max_queue_depth = to_usize(limits.rpc_work_queue).max(1);
        log.debug(Category::Http, || {
            format!("set work queue of depth {max_queue_depth}")
        });

        let mut handlers = Handlers::default();
        start_http_rpc(&mut handlers);
        ctx.hooks.register_handlers(&mut handlers);
        handlers.log_registrations(log);

        let shared = Arc::new(Shared {
            ctx: Arc::clone(ctx),
            allow,
            max_connections: to_usize(limits.rpc_max_connections).max(1),
            server_timeout: u64::from(limits.rpc_server_timeout),
            dispatcher: Dispatcher::new(handlers, max_queue_depth),
            rejecting: Mutex::new(false),
            stop_accepting: AtomicBool::new(false),
            disconnect_all: AtomicBool::new(false),
            connected_size: AtomicUsize::new(0),
            interrupt: ThreadInterrupt::default(),
        });
        let idle = SocketThread {
            shared: Arc::clone(&shared),
            listeners,
            connected: Vec::new(),
            next_id: 0,
            accept_failed: false,
            recv_buf: vec![0; RECV_BUFFER_SIZE],
        };
        let server = Self {
            shared,
            rpc_threads: to_usize(limits.rpc_threads).max(1),
            idle: Some(idle),
            thread: None,
        };
        Some((server, bound))
    }

    /// Port of `StartHTTPServer` (`core:src/httpserver.cpp:1397-1403`): the workers, then the socket
    /// thread. An error means the system refused a thread; the caller then calls [`Self::stop`].
    pub(crate) fn start(&mut self) -> io::Result<()> {
        self.shared.ctx.log.info(format!(
            "Starting HTTP server with {} worker threads",
            self.rpc_threads
        ));
        self.shared.dispatcher.pool.start(self.rpc_threads)?;
        let Some(state) = self.idle.take() else {
            return Ok(());
        };
        // A fault in the loop itself must not leave a process that listens and serves nobody.
        let run = move || match panic::catch_unwind(AssertUnwindSafe(|| state.run())) {
            Ok(state) => state,
            Err(_) => {
                own_error("the socket thread failed; exiting");
                process::exit(1);
            }
        };
        self.thread = Some(thread::Builder::new().name("http".to_owned()).spawn(run)?);
        Ok(())
    }

    /// Port of `InterruptHTTPServer` (`core:src/httpserver.cpp:1405-1415`): every request read from
    /// now on is answered 503, and the workers take no new one. Requests that wait for a worker are
    /// still run.
    pub(crate) fn interrupt(&self) {
        self.shared
            .ctx
            .log
            .debug(Category::Http, || "Interrupting HTTP server");
        // Reject all new requests
        *lock(&self.shared.rejecting) = true;
        // Interrupt pool after disabling requests
        self.shared.dispatcher.pool.interrupt();
    }

    /// Port of `StopHTTPServer` (`core:src/httpserver.cpp:1417-1450`): the workers finish what they
    /// have and are joined; accepting stops; each client is dropped once nothing is left to write to
    /// it, for at most `grace` (Core's 30 s); the socket thread is joined; clients still there are
    /// dropped as they are; the listeners are closed.
    ///
    /// A client that has not been answered since it last sent bytes counts as having something left,
    /// also one that connected and sent nothing (`core:src/httpserver.h:614-620`,
    /// `core:src/httpserver.cpp:1191`): it holds the stop until its idle timeout or `grace`.
    pub(crate) fn stop(mut self, grace: Duration) {
        let shared = &self.shared;
        let log = &shared.ctx.log;
        log.debug(Category::Http, || "Stopping HTTP server");
        log.debug(Category::Http, || "Waiting for HTTP worker threads to exit");
        shared.dispatcher.pool.stop();

        // Must precede DisconnectAllClients(): a connection accepted after
        // the count returns 0 would survive.
        shared.stop_accepting.store(true, Ordering::Release);
        // Disconnect clients as their remaining responses are flushed
        shared.disconnect_all.store(true, Ordering::Release);
        log.debug(
            Category::Http,
            || "Waiting for HTTP clients to disconnect gracefully",
        );
        let deadline = Instant::now().checked_add(grace);
        while self.thread.is_some() && shared.connected_size.load(Ordering::Acquire) != 0 {
            if deadline.is_some_and(|deadline| Instant::now() > deadline) {
                log.warning(
                    "Timeout waiting for HTTP clients to disconnect gracefully, continuing shutdown",
                );
                break;
            }
            thread::sleep(SELECT_TIMEOUT);
        }
        // Break HTTPServer I/O loop: stop accepting connections, sending and receiving data
        shared.interrupt.interrupt();
        // Wait for HTTPServer I/O thread to exit
        let state = match self.thread.take() {
            Some(thread) => thread.join().ok(),
            None => self.idle.take(),
        };
        // Force-remove any clients that survived the graceful wait, and close all listening sockets
        if let Some(state) = state
            && !state.connected.is_empty()
        {
            log.warning(format!(
                "Force-disconnecting {} HTTP client(s) that did not disconnect gracefully",
                state.connected.len()
            ));
        }
        log.debug(Category::Http, || "Stopped HTTP server");
    }
}

/// A limit from the control channel as a count. Lossless on every supported target.
fn to_usize(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `core:src/httpserver.cpp:1008-1016`, and the two cases in which this loop leaves the listeners
    /// out where Core's would spin.
    #[test]
    fn listeners_are_waited_on_below_the_cap_only() {
        assert!(listeners_wanted(0, 16, false, false));
        assert!(listeners_wanted(15, 16, false, false));
        assert!(!listeners_wanted(16, 16, false, false));
        assert!(!listeners_wanted(17, 16, false, false));
        assert!(!listeners_wanted(0, 16, true, false));
        assert!(!listeners_wanted(0, 16, false, true));
    }

    /// `core:src/util/threadinterrupt.cpp:36-40`: a sleep ends at once when interrupted, also when the
    /// interrupt came first.
    #[test]
    fn an_interrupt_ends_the_sleep() {
        let interrupt = Arc::new(ThreadInterrupt::default());
        assert!(!interrupt.interrupted());
        let started = Instant::now();
        interrupt.sleep_for(Duration::from_millis(20));
        assert!(started.elapsed() >= Duration::from_millis(20));

        let sleeper = {
            let interrupt = Arc::clone(&interrupt);
            thread::spawn(move || {
                let started = Instant::now();
                interrupt.sleep_for(Duration::from_secs(600));
                started.elapsed()
            })
        };
        interrupt.interrupt();
        assert!(sleeper.join().unwrap() < Duration::from_secs(300));
        assert!(interrupt.interrupted());
        let started = Instant::now();
        interrupt.sleep_for(Duration::from_secs(600));
        assert!(started.elapsed() < Duration::from_secs(300));
    }
}
