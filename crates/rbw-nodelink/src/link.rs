//! The link: calls, batches and long polls, and what is tried again.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rbw_http::{RECV_BUFFER_SIZE, ReceivedReply, ReplyError, ReplyParser, ReplyProgress};

use crate::error::LinkError;
use crate::lanes::{Held, Kind, Lanes, Refused};
use crate::target::{Stream, Target};
use crate::wire::{Answer, Request, batch_body, read_batch, read_single, single_body};

/// How long one read waits before the link looks at its deadline and at the interrupt again.
const READ_SLICE: Duration = Duration::from_millis(250);

/// How often a connect that failed for another reason than "refused" or "no socket" is tried again
/// before the node counts as not reachable (`spec/01` TR-103).
const CONNECT_RETRIES: u32 = 2;

/// How often a request that could not be written, or whose pooled connection turned out to be closed, is
/// sent again on a new connection: once for the lane's own connection and twice more (`spec/01` TR-103,
/// "pool plus two", where a lane keeps one).
const RESENDS: u32 = 3;

/// The numbers of the link. The product's are [`Limits::default`]; tests set smaller ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `NODE_INFLIGHT` (`spec/04` CS-080): how many calls may be at the node at once, 4 of its 16 slots
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:30`), the reserved connection among them. Less than 2
    /// counts as 2.
    pub inflight: usize,
    /// The largest batch (CS-081). A batch is one of the node's slots and one request body; 1000 calls
    /// with a hash each are under 200 KB of its 32 MiB (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:20-21`).
    pub batch_max: usize,
    /// After how long an idle connection is not used again (`spec/01` TR-103): before the node's own 30 s
    /// deadline for the next request (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:44`).
    pub idle_retire: Duration,
    /// How long a connect or one write may take, and how long past its own wait a long poll is waited for.
    pub io_timeout: Duration,
    /// How long the reply to a call may take. The specification gives this number for the edge's link
    /// alone (`spec/01` TR-106); it is the same here, 900 s, the time stock `bitcoin-cli` waits
    /// (`core:src/bitcoin-cli.cpp:65`). A call's own deadline comes first.
    pub reply_timeout: Duration,
    /// The largest reply body, as on the edge's link (`spec/01` TR-106). The largest replies of this link
    /// are raw blocks, at most 8 MB of hex (`core:src/consensus/consensus.h:13`).
    pub reply_max: u64,
    /// The first pause after a 503 of the node; it doubles up to [`Limits::backoff_max`] (`spec/01` TR-102).
    pub backoff_start: Duration,
    /// The longest pause between two tries after a 503 (`spec/01` TR-102).
    pub backoff_max: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            inflight: 4,
            batch_max: 1000,
            idle_retire: Duration::from_secs(20),
            io_timeout: Duration::from_secs(30),
            reply_timeout: Duration::from_secs(900),
            reply_max: 256 * 1024 * 1024,
            backoff_start: Duration::from_millis(50),
            backoff_max: Duration::from_secs(1),
        }
    }
}

/// Whose call it is and until when it is wanted (`spec/04` CS-064, CS-080).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Urgency {
    kind: Kind,
    deadline: Option<Instant>,
}

impl Urgency {
    /// A call of the barrier: it may use the reserved connection, bulk calls wait while it waits, and it
    /// ends by `deadline`, whatever the node does.
    pub fn barrier(deadline: Instant) -> Self {
        Self {
            kind: Kind::Barrier,
            deadline: Some(deadline),
        }
    }

    /// Anything else (a rescan, the mempool load, the follower on its own): never the reserved
    /// connection, and sent again without limit while the node's work queue is full.
    pub fn bulk() -> Self {
        Self {
            kind: Kind::Bulk,
            deadline: None,
        }
    }

    /// [`Urgency::bulk`] with a deadline: for a caller that holds something a barrier may need.
    pub fn bulk_until(deadline: Instant) -> Self {
        Self {
            kind: Kind::Bulk,
            deadline: Some(deadline),
        }
    }
}

/// Why one HTTP exchange gave no reply.
enum Trip {
    /// The connection was refused or there is no socket: the node is not there (TR-104).
    Absent,
    /// The connect failed for another reason.
    NoConnection,
    /// No whole request reached the node: the write failed, or a connection kept from an earlier call was
    /// closed under it. Sent again on a new connection.
    NotSent,
    /// The request was written and the connection ended, or broke, before a whole reply.
    NoReply,
    /// No whole reply came in time.
    TimedOut,
    /// [`NodeLink::interrupt`].
    Interrupted,
    /// What came back is not an HTTP reply this client reads.
    NotHttp,
    /// The reply's body is larger than [`Limits::reply_max`].
    TooLarge,
}

struct Inner {
    target: Target,
    limits: Limits,
    lanes: Lanes,
    /// The `Authorization` value as last made from its file; `None` before the first read and when the
    /// file gives none. Never logged, and on a unix socket never read.
    authorization: Mutex<Option<Vec<u8>>>,
    /// The `id` of the next call.
    next_id: AtomicU64,
}

/// The link to the node. See the crate documentation. A clone is the same link.
#[derive(Clone)]
pub struct NodeLink {
    inner: Arc<Inner>,
}

impl fmt::Debug for NodeLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeLink")
            .field("target", &self.inner.target)
            .finish_non_exhaustive()
    }
}

fn earliest(a: Instant, b: Option<Instant>) -> Instant {
    b.map_or(a, |b| a.min(b))
}

/// `now + time`; a time too long to add is as good as a year.
fn after(time: Duration) -> Instant {
    const YEAR: Duration = Duration::from_secs(365 * 24 * 3600);
    let now = Instant::now();
    now.checked_add(time.min(YEAR)).unwrap_or(now)
}

impl Inner {
    fn authorization(&self) -> MutexGuard<'_, Option<Vec<u8>>> {
        self.authorization
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the credential file again (`spec/06` SE-041). Nothing on a unix socket (SE-040).
    fn reload_authorization(&self) {
        if let Target::Tcp { credential, .. } = &self.target {
            *self.authorization() = credential.authorization();
        }
    }

    /// The head of a request: `POST /`, the node's RPC path
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:500-515`), and on TCP the credentials. Without any the
    /// request goes out bare, and the file is read before each one until it gives some.
    fn request_head(&self, body_len: usize) -> Vec<u8> {
        let mut head = format!(
            "POST / HTTP/1.1\r\nHost: rbitcoin-node\r\nContent-Type: application/json\r\n\
             Content-Length: {body_len}\r\n"
        )
        .into_bytes();
        if matches!(self.target, Target::Tcp { .. }) {
            if self.authorization().is_none() {
                self.reload_authorization();
            }
            if let Some(value) = self.authorization().as_deref() {
                head.extend_from_slice(b"Authorization: ");
                head.extend_from_slice(value);
                head.extend_from_slice(b"\r\n");
            }
        }
        head.extend_from_slice(b"\r\n");
        head
    }

    /// A new connection, within what is left of the call's time.
    fn connect(&self, until: Option<Instant>) -> Result<Stream, Trip> {
        let left = earliest(after(self.limits.io_timeout), until)
            .saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Trip::TimedOut);
        }
        Stream::connect(&self.target, left).map_err(|error| match error.kind() {
            ErrorKind::ConnectionRefused | ErrorKind::NotFound => Trip::Absent,
            _ if until.is_some_and(|until| Instant::now() >= until) => Trip::TimedOut,
            _ => Trip::NoConnection,
        })
    }

    /// Writes the request in one piece, each write within what is left of the call's time.
    fn write_request(
        &self,
        stream: &mut Stream,
        body: &[u8],
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let mut request = self.request_head(body.len());
        request.extend_from_slice(body);
        let left = earliest(after(self.limits.io_timeout), deadline)
            .saturating_duration_since(Instant::now());
        stream.set_write_timeout(left.max(Duration::from_millis(1)))?;
        stream.write_all(&request)?;
        stream.flush()
    }

    /// One request and its reply on the lane's connection, a kept one only for a request that is
    /// read-only: one that ends with no reply may have been closed while it was idle, or by a node that
    /// ran the call and then died. The connection stays with the lane only after a whole reply that says
    /// it stays open and has nothing behind it.
    fn round_trip(
        &self,
        held: &mut Held<'_>,
        body: &[u8],
        read_only: bool,
        deadline: Option<Instant>,
    ) -> Result<ReceivedReply, Trip> {
        let (mut stream, reused) = match held.take_stream().filter(|_| read_only) {
            Some(stream) => (stream, true),
            None => (self.connect(deadline)?, false),
        };
        self.write_request(&mut stream, body, deadline)
            .map_err(|_| Trip::NotSent)?;
        let until = earliest(after(self.limits.reply_timeout), deadline);

        let mut parser = ReplyParser::new(self.limits.reply_max, false);
        let mut buf = vec![0u8; RECV_BUFFER_SIZE];
        let mut received = false;
        // A kept connection that ends with nothing read is taken as closed while it was idle.
        let ended = |received: bool| {
            if reused && !received {
                Trip::NotSent
            } else {
                Trip::NoReply
            }
        };
        loop {
            if self.lanes.is_interrupted() {
                return Err(Trip::Interrupted);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Trip::TimedOut);
            }
            stream
                .set_read_timeout(left.min(READ_SLICE))
                .map_err(|_| ended(received))?;
            let n = match stream.read(&mut buf) {
                Ok(0) => return parser.finish().map_err(|_| ended(received)),
                Ok(n) => n,
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => return Err(ended(received)),
            };
            received = true;
            match parser.feed(buf.get(..n).unwrap_or_default()) {
                Ok(ReplyProgress::NeedMore) => {}
                Ok(ReplyProgress::Complete { reply, consumed }) => {
                    if consumed == n && reply.keep_alive() {
                        held.put_stream(stream);
                    }
                    return Ok(reply);
                }
                Err(ReplyError::BodyTooLarge) => return Err(Trip::TooLarge),
                Err(_) => return Err(Trip::NotHttp),
            }
        }
    }

    fn acquire(&self, kind: Kind, deadline: Option<Instant>) -> Result<Held<'_>, LinkError> {
        self.lanes
            .acquire(kind, deadline)
            .map_err(|refused| match refused {
                Refused::Interrupted => LinkError::Interrupted,
                Refused::Deadline => LinkError::Overloaded,
            })
    }

    /// Sends `body` until it has an HTTP 200, and gives that reply's body. What is tried again is listed
    /// in the crate documentation.
    fn exchange(
        &self,
        body: &[u8],
        read_only: bool,
        kind: Kind,
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, LinkError> {
        let mut backoff = self.limits.backoff_start;
        let mut credentials_read_again = false;
        let mut sent_again = false;
        let mut not_sent = 0u32;
        let mut no_connection = 0u32;
        let mut held = self.acquire(kind, deadline)?;
        loop {
            let reply = match self.round_trip(&mut held, body, read_only, deadline) {
                Ok(reply) => reply,
                Err(Trip::NoConnection) if no_connection < CONNECT_RETRIES => {
                    no_connection = no_connection.saturating_add(1);
                    drop(held);
                    let resumes = after(self.limits.backoff_start);
                    if deadline.is_some_and(|deadline| resumes >= deadline) {
                        return Err(LinkError::NotServing);
                    }
                    if !self.lanes.pause(kind, self.limits.backoff_start) {
                        return Err(LinkError::Interrupted);
                    }
                    held = self.acquire(kind, deadline)?;
                    continue;
                }
                Err(Trip::Absent | Trip::NoConnection) => return Err(LinkError::NotServing),
                Err(Trip::NotSent) if not_sent < RESENDS => {
                    not_sent = not_sent.saturating_add(1);
                    continue;
                }
                Err(Trip::NoReply) if read_only && !sent_again => {
                    sent_again = true;
                    continue;
                }
                Err(Trip::NotSent | Trip::NoReply) => return Err(LinkError::Lost),
                Err(Trip::TimedOut) => return Err(LinkError::TimedOut),
                Err(Trip::Interrupted) => return Err(LinkError::Interrupted),
                Err(Trip::NotHttp) => return Err(LinkError::Unexpected(None)),
                Err(Trip::TooLarge) => return Err(LinkError::TooLarge),
            };
            match reply.status {
                200 => return Ok(reply.body),
                // The node refuses at admission, before any call runs
                // (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1024-1033`).
                503 => {
                    // Nothing is held through the pause that a barrier call could use (CS-080).
                    drop(held);
                    let resumes = after(backoff);
                    if deadline.is_some_and(|deadline| resumes >= deadline) {
                        return Err(LinkError::Overloaded);
                    }
                    if !self.lanes.pause(kind, backoff) {
                        return Err(LinkError::Interrupted);
                    }
                    backoff = backoff.saturating_mul(2).min(self.limits.backoff_max);
                    held = self.acquire(kind, deadline)?;
                }
                401 if !credentials_read_again => {
                    credentials_read_again = true;
                    self.reload_authorization();
                }
                401 => return Err(LinkError::Credentials),
                status => return Err(LinkError::Unexpected(Some(status))),
            }
        }
    }

    /// `count` ids in a row; the first one.
    fn ids(&self, count: usize) -> u64 {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.next_id.fetch_add(count, Ordering::Relaxed)
    }

    fn call(
        &self,
        request: &Request,
        kind: Kind,
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, LinkError> {
        let id = self.ids(1);
        let body = single_body(request, id);
        let reply = self.exchange(&body, request.is_read_only(), kind, deadline)?;
        Ok(read_single(&reply, id).ok_or(LinkError::Unexpected(Some(200)))??)
    }
}

impl NodeLink {
    /// The link to the node at `target`. Nothing is connected or read yet.
    pub fn new(target: Target, limits: Limits) -> Self {
        Self {
            inner: Arc::new(Inner {
                lanes: Lanes::new(limits.inflight, limits.idle_retire),
                target,
                limits,
                authorization: Mutex::new(None),
                next_id: AtomicU64::new(1),
            }),
        }
    }

    /// The numbers the link was made with.
    pub fn limits(&self) -> &Limits {
        &self.inner.limits
    }

    /// Makes one call and gives the bytes of the node's `result`, exactly as it sent them.
    pub fn call(&self, request: &Request, urgency: Urgency) -> Result<Vec<u8>, LinkError> {
        self.inner.call(request, urgency.kind, urgency.deadline)
    }

    /// Makes many calls in one JSON-RPC batch, which is one request and one of the node's slots
    /// (`spec/04` CS-081), and gives their answers in the same order. It is sent again after a lost
    /// connection only if all its calls are read-only. No calls, no request.
    pub fn batch(&self, requests: &[Request], urgency: Urgency) -> Result<Vec<Answer>, LinkError> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        if requests.len() > self.inner.limits.batch_max {
            return Err(LinkError::BatchTooLarge);
        }
        let first_id = self.inner.ids(requests.len());
        let body = batch_body(requests, first_id);
        let read_only = requests.iter().all(Request::is_read_only);
        let reply = self
            .inner
            .exchange(&body, read_only, urgency.kind, urgency.deadline)?;
        read_batch(&reply, first_id, requests.len()).ok_or(LinkError::Unexpected(Some(200)))
    }

    /// Makes one of the node's waiting calls (`waitforblockheight` and its like), which the node answers
    /// after `wait` at the latest; the caller has put the same time into the parameters. It has a
    /// connection of its own outside the budget, one at a time, because the node holds no work-queue slot
    /// for it while it waits (`rbitcoin:docs/rpc.md:64`); it takes one to start and one to answer.
    /// Given up [`Limits::io_timeout`] after `wait`.
    pub fn long_poll(&self, request: &Request, wait: Duration) -> Result<Vec<u8>, LinkError> {
        let deadline = after(wait.saturating_add(self.inner.limits.io_timeout));
        self.inner.call(request, Kind::LongPoll, Some(deadline))
    }

    /// Ends every call, wait and pause of the link, now and from now on, with
    /// [`LinkError::Interrupted`]. A call that is reading its reply ends within a quarter of a second.
    pub fn interrupt(&self) {
        self.inner.lanes.interrupt();
    }

    /// Whether [`NodeLink::interrupt`] was called.
    pub fn is_interrupted(&self) -> bool {
        self.inner.lanes.is_interrupted()
    }

    /// Sleeps, unless the link is interrupted or is interrupted meanwhile. Says whether it slept it all.
    pub fn pause(&self, time: Duration) -> bool {
        self.inner.lanes.pause(Kind::Bulk, time)
    }
}
