//! The server under both fakes: a listener on a unix socket or on TCP, one thread per connection,
//! blocking I/O, and a stop that joins every thread.

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rbw_http::{Connection, ReadOutcome, Request};

use crate::reply;

/// How long the accept loop sleeps when nobody is connecting.
const ACCEPT_POLL: Duration = Duration::from_millis(1);
/// How long a connection waits for bytes before it looks at the stop flag again.
const READ_TICK: Duration = Duration::from_millis(20);
/// A reply that the client does not read for this long ends the connection.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// The pause after each byte of a dripped reply.
const DRIP_PAUSE: Duration = Duration::from_micros(200);

/// Locks `mutex`, whatever a panicking thread left behind: the data is plain state.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Unix seconds now, for `date` headers.
pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// Where a server listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Endpoint {
    /// A unix socket at this path, with these permission bits.
    Unix(PathBuf, u32),
    /// A TCP address.
    Tcp(SocketAddr),
}

enum Listener {
    Unix(UnixListener),
    Tcp(TcpListener),
}

/// One accepted connection.
pub(crate) enum Stream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Endpoint {
    /// Binds, without blocking accepts. Gives back the endpoint as bound: with the kernel's port
    /// where 0 was asked. A stale socket file is removed first, as the node does
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:414`).
    fn bind(&self) -> io::Result<(Listener, Endpoint)> {
        match self {
            Self::Unix(path, mode) => {
                let _ = fs::remove_file(path);
                let listener = UnixListener::bind(path)?;
                fs::set_permissions(path, fs::Permissions::from_mode(*mode))?;
                listener.set_nonblocking(true)?;
                Ok((Listener::Unix(listener), self.clone()))
            }
            Self::Tcp(addr) => {
                let listener = TcpListener::bind(addr)?;
                let bound = listener.local_addr()?;
                listener.set_nonblocking(true)?;
                Ok((Listener::Tcp(listener), Self::Tcp(bound)))
            }
        }
    }
}

impl Listener {
    fn accept(&self) -> io::Result<Stream> {
        match self {
            Self::Unix(listener) => listener.accept().map(|(stream, _)| Stream::Unix(stream)),
            Self::Tcp(listener) => listener.accept().map(|(stream, _)| Stream::Tcp(stream)),
        }
    }
}

impl Stream {
    /// Blocking mode with the read tick and the write timeout; on TCP, no delay, so that a dripped
    /// byte leaves at once.
    fn prepare(&self) -> io::Result<()> {
        match self {
            Self::Unix(stream) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(READ_TICK))?;
                stream.set_write_timeout(Some(WRITE_TIMEOUT))
            }
            Self::Tcp(stream) => {
                stream.set_nonblocking(false)?;
                stream.set_nodelay(true)?;
                stream.set_read_timeout(Some(READ_TICK))?;
                stream.set_write_timeout(Some(WRITE_TIMEOUT))
            }
        }
    }

    fn close(&self) {
        let _ = match self {
            Self::Unix(stream) => stream.shutdown(Shutdown::Both),
            Self::Tcp(stream) => stream.shutdown(Shutdown::Both),
        };
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(buf),
            Self::Tcp(stream) => stream.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.write(buf),
            Self::Tcp(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.flush(),
            Self::Tcp(stream) => stream.flush(),
        }
    }
}

/// What happens to the connection after the bytes of a [`Plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Then {
    /// It stays open for the next request.
    KeepAlive,
    /// It is closed.
    Close,
    /// It stays open and nothing more is written or read until the client closes or the server stops.
    Hang,
}

/// What to do about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    /// How long to wait first.
    pub(crate) wait: Duration,
    /// The bytes to write; may be none.
    pub(crate) bytes: Vec<u8>,
    /// Whether to write them one at a time.
    pub(crate) drip: bool,
    /// What then.
    pub(crate) then: Then,
}

impl Plan {
    /// Write `bytes` at once and keep the connection.
    pub(crate) fn send(bytes: Vec<u8>) -> Self {
        Self {
            wait: Duration::ZERO,
            bytes,
            drip: false,
            then: Then::KeepAlive,
        }
    }

    /// Write `bytes` at once and then do `then`.
    pub(crate) fn send_then(bytes: Vec<u8>, then: Then) -> Self {
        Self {
            then,
            ..Self::send(bytes)
        }
    }
}

/// Decides the reply to each complete request. Called on the connection's thread.
pub(crate) trait Handler: Send + Sync + 'static {
    /// `connection` counts the server's accepted connections from 1.
    fn handle(&self, connection: u64, request: Request) -> Plan;
}

struct Shared {
    stop: AtomicBool,
    /// While false, connections wait in the kernel's queue.
    accepting: AtomicBool,
    /// `None` while the listener is closed.
    listener: Mutex<Option<Listener>>,
    /// The connections' threads, each with the value of `epoch` when it was accepted.
    connections: Mutex<Vec<(u64, JoinHandle<()>)>>,
    /// Goes up with each [`Server::close_connections`]: a connection of an earlier one ends.
    epoch: AtomicU64,
    accepted: AtomicU64,
    handler: Arc<dyn Handler>,
}

/// A running listener with its threads.
pub(crate) struct Server {
    shared: Arc<Shared>,
    endpoint: Endpoint,
    accept: Option<JoinHandle<()>>,
}

impl Server {
    /// Binds `endpoint` and, unless `held`, starts accepting. A held server is bound, so a client
    /// can connect, and takes no connection out of the kernel's queue until [`Server::release`]:
    /// time for whoever starts it to finish setting up what the first request must find.
    pub(crate) fn start(
        endpoint: &Endpoint,
        handler: Arc<dyn Handler>,
        held: bool,
    ) -> io::Result<Self> {
        let (listener, endpoint) = endpoint.bind()?;
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            accepting: AtomicBool::new(!held),
            listener: Mutex::new(Some(listener)),
            connections: Mutex::new(Vec::new()),
            epoch: AtomicU64::new(0),
            accepted: AtomicU64::new(0),
            handler,
        });
        let for_thread = Arc::clone(&shared);
        let accept = thread::Builder::new()
            .name("fake-accept".into())
            .spawn(move || accept_loop(&for_thread))?;
        Ok(Self {
            shared,
            endpoint,
            accept: Some(accept),
        })
    }

    /// Lets a held server accept.
    pub(crate) fn release(&self) {
        self.shared.accepting.store(true, Ordering::SeqCst);
    }

    /// Where the server listens, as bound.
    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// How many connections were accepted so far.
    pub(crate) fn accepted(&self) -> u64 {
        self.shared.accepted.load(Ordering::SeqCst)
    }

    /// Closes the listening socket; connections that are open stay. When this returns, a connect is
    /// refused. A unix socket's file stays in place.
    pub(crate) fn close_listener(&self) {
        *lock(&self.shared.listener) = None;
    }

    /// Listens again on the same path or the same port.
    pub(crate) fn reopen_listener(&self) -> io::Result<()> {
        let mut slot = lock(&self.shared.listener);
        if slot.is_none() {
            *slot = Some(self.endpoint.bind()?.0);
        }
        Ok(())
    }

    /// Ends every connection that is open, whatever it is doing, and joins its thread. The listener
    /// stays as it is.
    pub(crate) fn close_connections(&self) {
        let epoch = self
            .shared
            .epoch
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let ending: Vec<_> = {
            let mut connections = lock(&self.shared.connections);
            let (old, new) = std::mem::take(&mut *connections)
                .into_iter()
                .partition(|(of, _)| *of < epoch);
            *connections = new;
            old
        };
        for (_, connection) in ending {
            let _ = connection.join();
        }
    }

    /// Stops accepting, ends every connection and joins every thread. Safe to call twice.
    pub(crate) fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        let connections = std::mem::take(&mut *lock(&self.shared.connections));
        for (_, connection) in connections {
            let _ = connection.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(shared: &Arc<Shared>) {
    while !shared.stop.load(Ordering::SeqCst) {
        let accepted = if shared.accepting.load(Ordering::SeqCst) {
            lock(&shared.listener).as_ref().map(Listener::accept)
        } else {
            None
        };
        let Some(Ok(stream)) = accepted else {
            // Held, closed, nobody there, or an error such as too many open files: look again
            // shortly.
            thread::sleep(ACCEPT_POLL);
            continue;
        };
        let id = shared
            .accepted
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let epoch = shared.epoch.load(Ordering::SeqCst);
        let for_thread = Arc::clone(shared);
        let spawned = thread::Builder::new()
            .name("fake-conn".into())
            .spawn(move || connection(&for_thread, epoch, id, stream));
        if let Ok(handle) = spawned {
            let mut connections = lock(&shared.connections);
            connections.retain(|(_, handle)| !handle.is_finished());
            connections.push((epoch, handle));
        }
    }
    *lock(&shared.listener) = None;
}

fn timed_out(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// Whether the server closes after the reply to `request`, as hyper does: the request says
/// `Connection: close`, or is HTTP/1.0 and does not say `keep-alive`.
fn asks_to_close(request: &Request) -> bool {
    match request.header(b"Connection") {
        Some(value) if value.eq_ignore_ascii_case(b"close") => true,
        Some(value) if value.eq_ignore_ascii_case(b"keep-alive") => false,
        _ => request.version().minor == 0,
    }
}

impl Shared {
    /// Whether a connection accepted at `epoch` is to end.
    fn ending(&self, epoch: u64) -> bool {
        self.stop.load(Ordering::SeqCst) || self.epoch.load(Ordering::SeqCst) != epoch
    }
}

/// Serves one connection until it ends, is closed or the server stops.
fn connection(shared: &Shared, epoch: u64, id: u64, mut stream: Stream) {
    if stream.prepare().is_err() {
        return;
    }
    let mut http = Connection::new();
    let mut chunk = vec![0u8; rbw_http::RECV_BUFFER_SIZE];
    while !shared.ending(epoch) {
        match http.try_read_request(0, unix_now()) {
            ReadOutcome::Complete(request) => {
                let last = asks_to_close(&request);
                let plan = shared.handler.handle(id, request);
                if !execute(shared, epoch, &mut stream, &plan) || last {
                    break;
                }
                http.reply_queued(true);
            }
            ReadOutcome::Incomplete => match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => http.receive(chunk.get(..n).unwrap_or_default()),
                // Nothing came within the tick, or a signal did: the loop looks at the stop flag.
                Err(error) if timed_out(&error) || error.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            },
            ReadOutcome::Rejected(_) => {
                // What hyper answers to a request it cannot read.
                let _ = stream.write_all(&reply::node(400, &[], b"", unix_now()));
                break;
            }
            ReadOutcome::Busy | ReadOutcome::Held | ReadOutcome::Failed => break,
        }
    }
    stream.close();
}

/// Carries out `plan`. False when the connection is to be closed.
fn execute(shared: &Shared, epoch: u64, stream: &mut Stream, plan: &Plan) -> bool {
    let stopping = || shared.ending(epoch);

    if let Some(until) = Instant::now().checked_add(plan.wait) {
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if stopping() {
                return false;
            }
            thread::sleep(left.min(READ_TICK));
        }
    }

    let written = if plan.drip {
        plan.bytes.iter().all(|byte| {
            let sent = stream.write_all(&[*byte]).is_ok();
            thread::sleep(DRIP_PAUSE);
            sent && !stopping()
        })
    } else {
        stream.write_all(&plan.bytes).is_ok()
    };

    match plan.then {
        Then::KeepAlive => written,
        Then::Close => false,
        Then::Hang => {
            let mut scratch = [0u8; 512];
            loop {
                match stream.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if timed_out(&error) || error.kind() == ErrorKind::Interrupted => {
                        if stopping() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            false
        }
    }
}
