//! The link to the node: a blocking JSON-RPC client on the node's unix socket, or on TCP with the
//! node's Bearer token (`spec/01-transport.md` section 6.3, TR-100 to TR-106), and the probe, which
//! says when the node serves (`spec/07-launcher.md` LA-067) and makes the calls that belong to the node's
//! start ([`StartCalls`], LA-057). Nothing here is a port of Core, which has no such link; the facts about
//! the node are cited as `rbitcoin:<path>:<line>` at the pin.
//!
//! One call is one HTTP request, `POST /` with the body
//! `{"jsonrpc":"2.0","id":<n>,"method":"<name>","params":[...]}` (TR-082), on a connection taken
//! from a small pool. The reply is read whole with `rbw_http::ReplyParser`, and the bytes of its
//! `result` or `error` member are handed back unchanged (TR-084).
//!
//! What can go wrong, and what a caller sees ([`LinkFault`]):
//!
//! * the node is not serving, or the connection is refused, or there is no socket: `NotServing`
//!   (TR-104), and the probe takes over until the node answers again;
//! * the node's 503 (its work queue is full, before any call ran): sent again after 50 ms, then
//!   twice that, up to 1 s, until [`LinkLimits::admit_deadline`]; then `Overloaded` (TR-102);
//! * the node's 401: the token file is read again and the request sent again, once; then
//!   `Credentials` (TR-105);
//! * a connect that failed for another reason: tried twice more, then `NotServing`;
//! * a request that could not be written, or a pooled connection that turns out to be closed:
//!   sent again on a new connection. A pooled connection that ends with no reply may have been
//!   closed while it was idle, or by a node that ran the call and then died, and nothing tells the
//!   two apart: only a read-only call, and one that waits at the node, goes on a pooled connection,
//!   any other has a new one;
//! * the connection lost after the request was written, or no reply within
//!   [`LinkLimits::reply_timeout`]: a read-only call is sent again once, any other is `Lost`: it
//!   may have run (TR-103);
//! * anything that is not the JSON-RPC reply to this call: `Unexpected` (TR-106), `TooLarge` past
//!   [`LinkLimits::reply_max`].
//!
//! At most [`LinkLimits::inflight`] calls are in flight (TR-101); the others wait, each holding
//! its worker. Memory: a call holds its request body once and its reply once; the pool holds at
//! most [`LinkLimits::pool_max`] idle connections.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rbw_coreutil::{SafeChars, sanitize_string, trim_bytes};
use rbw_http::{RECV_BUFFER_SIZE, ReceivedReply, ReplyError, ReplyParser, ReplyProgress};
use rbw_ipc::{EdgeConfig, Message, NodeLink as NodeLinkConfig};
use rbw_json::{Top, VType, Value, scan_members, scan_top};

use crate::envelope::{ErrorObject, Outcome};
use crate::pool::lock;
use crate::rpc::{LinkFault, NodeCall, NodeLink};
use crate::{Control, Ctx};

/// The first pause after a 503 of the node; it doubles up to [`BACKOFF_MAX`] (TR-102).
const BACKOFF_START: Duration = Duration::from_millis(50);

/// The longest pause between two tries after a 503 (TR-102).
const BACKOFF_MAX: Duration = Duration::from_secs(1);

/// How long one read waits before the link looks at its deadline and at the stop flag again.
const READ_SLICE: Duration = Duration::from_millis(250);

/// The most bytes read of a token file, which holds one short line
/// (`rbitcoin:crates/rbitcoin-rpc/src/auth.rs:162-214`).
const TOKEN_FILE_MAX: u64 = 4096;

/// How often a connect that failed for another reason than "refused" or "no socket" is tried again
/// before the node counts as not reachable (TR-103, TR-104).
const CONNECT_RETRIES: usize = 2;

/// The most characters of an error message of the node's that a line of ours repeats.
const NODE_MESSAGE_MAX: usize = 1000;

/// The numbers of the node link. The product's are [`LinkLimits::default`]; a test build sets
/// smaller ones through [`crate::Hooks::link_limits`]. `spec/01-transport.md` names the first four
/// and leaves the others open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkLimits {
    /// `PROXY_INFLIGHT` (TR-101): how many forwarded calls may be in flight on the link. A call
    /// the node parks without a slot (`waitforblock`, `waitforblockheight`, `waitfornewblock`,
    /// `getblocktemplate` with `longpollid`) stops counting once it is written.
    pub inflight: usize,
    /// `NODE_ADMIT_DEADLINE` (TR-102): how long a call is sent again while the node answers 503.
    pub admit_deadline: Duration,
    /// How many idle connections the pool keeps (TR-103).
    pub pool_max: usize,
    /// After how long an idle pooled connection is closed (TR-103): before the node's own 30 s
    /// deadline for the next request (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:44`).
    pub idle_retire: Duration,
    /// How long a TCP connect and the writing of a request may take.
    pub io_timeout: Duration,
    /// How long the link waits for the reply to a call that is no long poll. The specification
    /// leaves it open; 900 s is the time stock `bitcoin-cli` waits by default, so no stock client is
    /// listening when it ends (`core:src/bitcoin-cli.cpp:65`). A long poll has no limit: its caller
    /// chose its timeout, and the edge's shutdown ends it.
    pub reply_timeout: Duration,
    /// The largest reply body read from the node. The specification leaves it open. 256 MiB is
    /// several times the largest reply a full node gives in practice (`getrawmempool true` on a
    /// full mempool, `getblock` at verbosity 3 of a 4 MB block), and bounds what one call makes
    /// the edge hold.
    pub reply_max: u64,
    /// How often the node is asked whether it serves while it does not (LA-067).
    pub probe_interval: Duration,
}

impl Default for LinkLimits {
    fn default() -> Self {
        Self {
            inflight: 8,
            admit_deadline: Duration::from_secs(30),
            pool_max: 16,
            idle_retire: Duration::from_secs(20),
            io_timeout: Duration::from_secs(30),
            reply_timeout: Duration::from_secs(900),
            reply_max: 256 * 1024 * 1024,
            probe_interval: Duration::from_secs(1),
        }
    }
}

/// A connection to the node.
enum Stream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Stream {
    fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        // A zero timeout is an error to the standard library; the callers pass none.
        match self {
            Self::Unix(stream) => stream.set_read_timeout(Some(timeout)),
            Self::Tcp(stream) => stream.set_read_timeout(Some(timeout)),
        }
    }

    fn set_write_timeout(&self, timeout: Duration) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.set_write_timeout(Some(timeout)),
            Self::Tcp(stream) => stream.set_write_timeout(Some(timeout)),
        }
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

/// Where the node's RPC is (TR-100).
enum Target {
    /// The node's unix socket. The node asks for no credential there
    /// (`rbitcoin:docs/rpc.md:56-58`).
    Unix(PathBuf),
    /// TCP, with the Bearer token of this file (`rbitcoin:docs/rpc.md:59`, `:68-72`).
    Tcp {
        addr: SocketAddr,
        token_file: PathBuf,
    },
}

/// Why one HTTP exchange gave no reply.
enum Trip {
    /// The connection was refused or there is no socket: the node is not there (TR-104).
    Absent,
    /// The connect failed for another reason.
    NoConnection,
    /// Nothing of the request reached a node that could run it: the write failed, or a pooled
    /// connection was closed under it. Sent again on a new connection.
    NotSent,
    /// The request was written and the connection ended, or broke, before a whole reply.
    NoReply,
    /// The request was written and no whole reply came in time.
    TimedOut,
    /// The edge is stopping and the call is a long poll.
    Interrupted,
    /// What came back is not an HTTP reply this client reads.
    NotHttp,
    /// The reply's body is larger than [`LinkLimits::reply_max`].
    TooLarge,
}

/// What the edge asks of the node when it starts to serve, because the node's conf file has no key for it
/// (`spec/07-launcher.md` LA-057). Each is asked once, and not again when the node serves again after a pause: a
/// client may have set another time by then, or taken a peer away.
pub(crate) struct StartCalls {
    /// The time for the node's clocks, until it has it.
    mock_time: Option<u64>,
    /// The peers that the node was not told of yet.
    add_nodes: VecDeque<String>,
}

impl StartCalls {
    /// Those of the configuration.
    pub(crate) fn new(config: &EdgeConfig) -> Self {
        Self {
            mock_time: config.mock_time,
            add_nodes: config.add_nodes.iter().cloned().collect(),
        }
    }
}

/// The message of an error of the node's, for a line of ours: what it says, without the characters that a terminal
/// would act on.
fn node_message(error: &ErrorObject) -> String {
    let error = Value::read(&error.json).unwrap_or(Value::NULL);
    let message = error.find_value("message").get_str().unwrap_or_default();
    // The safe characters are ASCII, so it can be cut anywhere.
    let mut message = sanitize_string(message, SafeChars::Default);
    message.truncate(NODE_MESSAGE_MAX);
    message
}

/// A place in the budget of TR-101, given back when dropped or released.
struct Permit<'a> {
    link: &'a Inner,
    held: bool,
}

impl Permit<'_> {
    fn release(&mut self) {
        if self.held {
            self.held = false;
            let mut inflight = lock(&self.link.inflight);
            *inflight = inflight.saturating_sub(1);
            drop(inflight);
            self.link.inflight_freed.notify_one();
        }
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

struct Inner {
    ctx: Arc<Ctx>,
    control: Control,
    target: Target,
    /// The chain's name as `getblockchaininfo` reports it
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:1200-1209`).
    chain: &'static str,
    limits: LinkLimits,
    /// The idle connections and when each was put back.
    idle: Mutex<Vec<(Stream, Instant)>>,
    /// How many calls hold a place in the budget.
    inflight: Mutex<usize>,
    inflight_freed: Condvar,
    /// The token as last read from its file; `None` before the first read and when the file
    /// cannot be read. Never logged.
    token: Mutex<Option<Vec<u8>>>,
    /// The `id` of the next request on the link.
    next_id: AtomicU64,
    /// Whether the node serves: the probe sets it, a refused connection clears it.
    serving: Mutex<bool>,
    /// Wakes the probe: the node stopped serving, or the edge stops.
    changed: Condvar,
    /// The edge is stopping: long polls end, the probe ends.
    interrupted: AtomicBool,
    /// Whether the probe's warning about another chain was written: it is written once.
    warned_chain: AtomicBool,
    /// Whether the probe's warning about its credentials was written: it is written once.
    warned_credentials: AtomicBool,
}

/// The link to the node. See the module documentation. A clone is the same link.
#[derive(Clone)]
pub(crate) struct Link {
    inner: Arc<Inner>,
}

/// The token in a file's content: its bytes without the whitespace around them, if they can stand
/// in a header line (`rbitcoin:crates/rbitcoin-rpc/src/auth.rs:186-199` trims the same way).
fn token_of(content: &[u8]) -> Option<Vec<u8>> {
    let token = trim_bytes(content);
    (!token.is_empty() && token.iter().all(|c| (0x21..=0x7e).contains(c))).then(|| token.to_vec())
}

/// The JSON-RPC request of one call (TR-082). `method` is a name of the method table and `params`
/// the JSON text of an array, so nothing needs escaping.
fn request_body(id: &str, method: &str, params: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(params.len().saturating_add(method.len()).saturating_add(64));
    body.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
    body.extend_from_slice(id.as_bytes());
    body.extend_from_slice(b",\"method\":\"");
    body.extend_from_slice(method.as_bytes());
    body.extend_from_slice(b"\",\"params\":");
    body.extend_from_slice(params);
    body.push(b'}');
    body
}

/// The parameters of a call of the edge's own.
fn array(params: impl IntoIterator<Item = Value>) -> Value {
    let mut array = Value::array();
    // Cannot fail: `array` is an array.
    let _ = array.push_all(params);
    array
}

/// What the node's reply holds for the call with this `id` (TR-082, TR-084): the bytes of its
/// `result`, or of its `error` when that is an object with an integer `code`, which is all that is
/// read of either. `None` for anything else: no JSON, no object, another `id`, neither member
/// (TR-106).
fn splice(mut body: Vec<u8>, id: &str) -> Option<Outcome> {
    let Ok(Top::Object(members)) = scan_top(&body) else {
        return None;
    };
    let find = |key: &[u8]| members.iter().find(|member| member.key == key);
    if find(b"id")?.value.get(&body)? != id.as_bytes() {
        return None;
    }
    if let Some(error) = find(b"error")
        && error.vtype != VType::Null
    {
        let code = scan_members(&body, error.value)
            .ok()?
            .into_iter()
            .find(|member| member.key == b"code" && member.vtype == VType::Num)?;
        let code = Value::read(code.value.get(&body)?)
            .ok()?
            .get_int::<i32>()
            .ok()?;
        let json = error.value.get(&body)?.to_vec();
        return Some(Outcome::Error(ErrorObject { json, code }));
    }
    let result = find(b"result")?.value;
    body.truncate(result.end);
    body.drain(..result.start.min(body.len()));
    Some(Outcome::Result(body))
}

/// The answer to a wait call that the edge's shutdown ended (TR-016): Core's result of
/// `waitfornewblock`, `waitforblock` and `waitforblockheight` on exit, the current tip as
/// `{"hash":...,"height":...}` (`core:src/rpc/blockchain.cpp:381-384`, `:442-445`, `:505-508`),
/// made of the node's own bytes for `bestblockhash` and `blocks` in its `getblockchaininfo`.
fn tip_of(chain_info: &[u8]) -> Option<Vec<u8>> {
    let Ok(Top::Object(members)) = scan_top(chain_info) else {
        return None;
    };
    let bytes = |key: &[u8], vtype: VType| {
        members
            .iter()
            .find(|member| member.key == key && member.vtype == vtype)
            .and_then(|member| member.value.get(chain_info))
    };
    let hash = bytes(b"bestblockhash", VType::Str)?;
    let height = bytes(b"blocks", VType::Num)?;
    Some([b"{\"hash\":", hash, b",\"height\":", height, b"}"].concat())
}

/// The `chain` of a `getblockchaininfo` result, when it is a string.
fn chain_of(chain_info: &[u8]) -> Option<Vec<u8>> {
    let Ok(Top::Object(members)) = scan_top(chain_info) else {
        return None;
    };
    let chain = members
        .iter()
        .find(|member| member.key == b"chain" && member.vtype == VType::Str)?;
    let chain = Value::read(chain.value.get(chain_info)?).ok()?;
    Some(chain.val_bytes().to_vec())
}

impl Inner {
    fn interrupted(&self) -> bool {
        self.interrupted.load(Ordering::Acquire)
    }

    fn is_serving(&self) -> bool {
        *lock(&self.serving)
    }

    fn set_serving(&self, serving: bool) {
        *lock(&self.serving) = serving;
        self.changed.notify_all();
    }

    /// Sleeps, unless the edge is stopping or stops meanwhile. Says whether it slept it all.
    fn pause(&self, time: Duration) -> bool {
        let guard = lock(&self.serving);
        let _ = self
            .changed
            .wait_timeout_while(guard, time, |_| !self.interrupted())
            .unwrap_or_else(PoisonError::into_inner);
        !self.interrupted()
    }

    /// Takes a place in the budget, waiting for one (TR-101).
    fn acquire(&self) -> Permit<'_> {
        let mut inflight = lock(&self.inflight);
        while *inflight >= self.limits.inflight.max(1) {
            inflight = self
                .inflight_freed
                .wait(inflight)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *inflight = inflight.saturating_add(1);
        Permit {
            link: self,
            held: true,
        }
    }

    /// Reads the token file again (TR-100, TR-105). The edge reads it itself; it is never in a
    /// message, an argument or a log line.
    fn reload_token(&self) {
        if let Target::Tcp { token_file, .. } = &self.target {
            let mut content = Vec::new();
            let read = File::open(token_file)
                .and_then(|file| file.take(TOKEN_FILE_MAX).read_to_end(&mut content));
            *lock(&self.token) = read.ok().and_then(|_| token_of(&content));
        }
    }

    /// The head of a request: `POST /`, the node's only RPC path
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:500-515`), and on TCP the token.
    fn request_head(&self, body_len: usize) -> Vec<u8> {
        let mut head = format!(
            "POST / HTTP/1.1\r\nHost: rbitcoin-node\r\nContent-Type: application/json\r\n\
             Content-Length: {body_len}\r\n"
        )
        .into_bytes();
        if matches!(self.target, Target::Tcp { .. }) {
            if lock(&self.token).is_none() {
                self.reload_token();
            }
            if let Some(token) = lock(&self.token).as_deref() {
                head.extend_from_slice(b"Authorization: Bearer ");
                head.extend_from_slice(token);
                head.extend_from_slice(b"\r\n");
            }
        }
        head.extend_from_slice(b"\r\n");
        head
    }

    fn connect(&self) -> io::Result<Stream> {
        match &self.target {
            Target::Unix(path) => UnixStream::connect(path).map(Stream::Unix),
            Target::Tcp { addr, .. } => {
                let stream = TcpStream::connect_timeout(addr, self.limits.io_timeout)?;
                // The head and the body are two writes.
                stream.set_nodelay(true)?;
                Ok(Stream::Tcp(stream))
            }
        }
    }

    /// A connection from the pool, or a new one; the second value says which. Idle connections
    /// past [`LinkLimits::idle_retire`] are closed here (TR-103).
    fn checkout(&self) -> io::Result<(Stream, bool)> {
        let pooled = {
            let mut idle = lock(&self.idle);
            let now = Instant::now();
            idle.retain(|(_, since)| now.duration_since(*since) < self.limits.idle_retire);
            idle.pop()
        };
        match pooled {
            Some((stream, _)) => Ok((stream, true)),
            None => Ok((self.connect()?, false)),
        }
    }

    fn checkin(&self, stream: Stream) {
        let mut idle = lock(&self.idle);
        if idle.len() < self.limits.pool_max {
            idle.push((stream, Instant::now()));
        }
    }

    /// One request and its reply on one connection, a pooled one only for a call that changes nothing.
    /// A connection goes back to the pool only after a whole reply that says it stays open and has
    /// nothing behind it.
    fn round_trip(
        &self,
        body: &[u8],
        read_only: bool,
        long_poll: bool,
        permit: &mut Permit<'_>,
    ) -> Result<ReceivedReply, Trip> {
        // The calls the node parks change nothing either.
        let connection = if read_only || long_poll {
            self.checkout()
        } else {
            self.connect().map(|stream| (stream, false))
        };
        let (mut stream, reused) = connection.map_err(|error| match error.kind() {
            ErrorKind::ConnectionRefused | ErrorKind::NotFound => Trip::Absent,
            _ => Trip::NoConnection,
        })?;
        let head = self.request_head(body.len());
        stream
            .set_write_timeout(self.limits.io_timeout)
            .and_then(|()| stream.write_all(&head))
            .and_then(|()| stream.write_all(body))
            .and_then(|()| stream.flush())
            .map_err(|_| Trip::NotSent)?;
        if long_poll {
            // The node gives up the call's slot while it waits (`rbitcoin:docs/rpc.md:64`).
            permit.release();
        }

        let mut parser = ReplyParser::new(self.limits.reply_max, false);
        let mut buf = vec![0u8; RECV_BUFFER_SIZE];
        let mut received = false;
        let started = Instant::now();
        // A pooled connection that ends with nothing read is taken as closed while it was idle. The
        // node may have run the call all the same, which one that changes nothing does not mind.
        let ended = |received: bool| {
            if reused && !received {
                Trip::NotSent
            } else {
                Trip::NoReply
            }
        };
        loop {
            let slice = if long_poll {
                if self.interrupted() {
                    return Err(Trip::Interrupted);
                }
                READ_SLICE
            } else {
                let left = self.limits.reply_timeout.saturating_sub(started.elapsed());
                if left.is_zero() {
                    return Err(Trip::TimedOut);
                }
                left.min(READ_SLICE)
            };
            stream
                .set_read_timeout(slice)
                .map_err(|_| ended(received))?;
            let n = match stream.read(&mut buf) {
                Ok(0) => {
                    return parser.finish().map_err(|_| ended(received));
                }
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
                        self.checkin(stream);
                    }
                    return Ok(reply);
                }
                Err(ReplyError::BodyTooLarge) => return Err(Trip::TooLarge),
                Err(_) => return Err(Trip::NotHttp),
            }
        }
    }

    /// One call: the request, the tries the module documentation lists, and the node's answer.
    /// `probe` says that the caller is the probe, whose warnings are written once.
    fn exchange(
        &self,
        call: &NodeCall<'_>,
        permit: &mut Permit<'_>,
        probe: bool,
    ) -> Result<Outcome, LinkFault> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let body = request_body(&id, call.method, call.params);
        let started = Instant::now();
        let mut backoff = BACKOFF_START;
        let mut token_read_again = false;
        let mut sent_again = false;
        let mut not_sent = 0usize;
        let mut no_connection = 0usize;
        loop {
            let reply = match self.round_trip(&body, call.read_only, call.long_poll, permit) {
                Ok(reply) => reply,
                Err(Trip::NoConnection) if no_connection < CONNECT_RETRIES => {
                    no_connection = no_connection.saturating_add(1);
                    if !self.pause(BACKOFF_START) {
                        return Err(LinkFault::NotServing);
                    }
                    continue;
                }
                Err(Trip::Absent | Trip::NoConnection) => {
                    self.set_serving(false);
                    return Err(LinkFault::NotServing);
                }
                Err(Trip::NotSent) => {
                    // Each pooled connection can fail this way once, then a new one twice.
                    not_sent = not_sent.saturating_add(1);
                    if not_sent > self.limits.pool_max.saturating_add(2) {
                        return Err(LinkFault::Lost);
                    }
                    continue;
                }
                Err(Trip::NoReply) if call.read_only && !sent_again => {
                    sent_again = true;
                    continue;
                }
                Err(Trip::NoReply | Trip::TimedOut) => return Err(LinkFault::Lost),
                Err(Trip::Interrupted) => return Err(LinkFault::ShuttingDown),
                Err(Trip::NotHttp) => return Err(LinkFault::Unexpected(None)),
                Err(Trip::TooLarge) => return Err(LinkFault::TooLarge),
            };
            match reply.status {
                200 => {
                    return splice(reply.body, &id).ok_or(LinkFault::Unexpected(Some(200)));
                }
                // The node refuses at admission, before any call runs
                // (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1024-1033`).
                503 => {
                    let waited = started.elapsed().saturating_add(backoff);
                    if waited > self.limits.admit_deadline || !self.pause(backoff) {
                        return Err(LinkFault::Overloaded);
                    }
                    backoff = backoff.saturating_mul(2).min(BACKOFF_MAX);
                }
                401 if !token_read_again => {
                    token_read_again = true;
                    self.reload_token();
                }
                401 => {
                    if !probe || !self.warned_credentials.swap(true, Ordering::AcqRel) {
                        self.warn_credentials();
                    }
                    return Err(LinkFault::Credentials);
                }
                status => return Err(LinkFault::Unexpected(Some(status))),
            }
        }
    }

    /// TR-105: the path of the token file is logged, never the token.
    fn warn_credentials(&self) {
        let what = match &self.target {
            Target::Unix(_) => {
                "the node refused a request on its socket as unauthorized".to_owned()
            }
            Target::Tcp { token_file, .. } => format!(
                "the node refused the token of {}",
                token_file.to_string_lossy()
            ),
        };
        self.ctx.log.warning(format!("rbw-edge: {what}"));
    }

    /// A call of the edge's own: outside the budget, and sent again when its reply does not come, which none of these
    /// minds.
    fn own_call(
        &self,
        method: &'static str,
        params: &Value,
        probe: bool,
    ) -> Result<Outcome, LinkFault> {
        let call = NodeCall {
            method,
            params: &params.write(),
            long_poll: false,
            read_only: true,
        };
        let mut no_permit = Permit {
            link: self,
            held: false,
        };
        self.exchange(&call, &mut no_permit, probe)
    }

    /// Asks the node for its chain state.
    fn chain_info(&self, probe: bool) -> Option<Vec<u8>> {
        match self.own_call("getblockchaininfo", &Value::array(), probe) {
            Ok(Outcome::Result(result)) => Some(result),
            _ => None,
        }
    }

    /// LA-067: the node serves when `getblockchaininfo` succeeds on the link and its `chain` is the
    /// launcher's. A node of another chain is never reported; it is warned about once.
    fn probe(&self) -> bool {
        let Some(chain) = self.chain_info(true).as_deref().and_then(chain_of) else {
            return false;
        };
        if chain == self.chain.as_bytes() {
            return true;
        }
        if !self.warned_chain.swap(true, Ordering::AcqRel) {
            // The name is the node's text: only what a chain name can hold is printed.
            let theirs: String = chain
                .iter()
                .take(16)
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|&c| char::from(c))
                .collect();
            self.ctx.log.warning(format!(
                "rbw-edge: the node on the link answers for chain {theirs}, not {}: not serving",
                self.chain
            ));
        }
        false
    }

    /// Gives the node the time of the start, if there is one, before anybody hears that it serves, so that no
    /// transaction comes into its mempool with another. Its conf key for the time sets the clock of its chain alone;
    /// this call also sets those of its mempool and of its peers
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/mine.rs:557-573`).
    ///
    /// `false` when the node gave no answer: it is then asked again, as by the probe. An error of the node's is the
    /// text that ends the start.
    fn set_clock(&self, calls: &mut StartCalls) -> Result<bool, String> {
        let Some(seconds) = calls.mock_time else {
            return Ok(true);
        };
        match self.own_call("setmocktime", &array([Value::uint(seconds)]), true) {
            Ok(Outcome::Result(_)) => {
                calls.mock_time = None;
                Ok(true)
            }
            Ok(Outcome::Error(error)) => Err(format!(
                "rbitcoin-node does not take the time of -mocktime={seconds}: {}",
                node_message(&error)
            )),
            Err(_) => Ok(false),
        }
    }

    /// Tells the node of the peers that are left, one after the other; it keeps a connection to each from then on. It
    /// looks a name up before it answers (`rbitcoin:crates/rbitcoin-net/src/peers.rs:4192-4210`, `:4411-4425`), so
    /// nobody waits for this. A peer that it does not take is a warning, and the next one follows. When the node stops
    /// serving meanwhile, the rest waits until it serves again.
    fn name_peers(&self, calls: &mut StartCalls) {
        while !self.interrupted()
            && let Some(node) = calls.add_nodes.pop_front()
        {
            let params = array([Value::str(node.as_str()), Value::str("add")]);
            let problem = match self.own_call("addnode", &params, true) {
                Ok(Outcome::Result(_)) => continue,
                Ok(Outcome::Error(error)) => node_message(&error),
                Err(LinkFault::NotServing) => {
                    calls.add_nodes.push_front(node);
                    return;
                }
                Err(_) => "it gave no answer".to_owned(),
            };
            self.ctx.log.warning(format!(
                "rbw-edge: the node did not take -addnode={node}: {problem}"
            ));
        }
    }

    /// The probe's thread: while the node does not serve it is asked every
    /// [`LinkLimits::probe_interval`]; when it starts to answer the launcher is told
    /// (`rbw_ipc::Message::NodeServing`), once for each time it starts. `calls` go to the node the first time.
    fn probe_loop(&self, mut calls: StartCalls) {
        loop {
            {
                let serving = lock(&self.serving);
                drop(
                    self.changed
                        .wait_while(serving, |serving| *serving && !self.interrupted())
                        .unwrap_or_else(PoisonError::into_inner),
                );
            }
            if self.interrupted() {
                return;
            }
            let ready = if self.probe() {
                self.set_clock(&mut calls)
            } else {
                Ok(false)
            };
            match ready {
                Ok(true) => {
                    self.set_serving(true);
                    // A launcher that is gone needs no word; the main thread sees the channel end.
                    let _ = self.control.send(&Message::NodeServing);
                    self.name_peers(&mut calls);
                }
                Ok(false) => {
                    if !self.pause(self.limits.probe_interval) {
                        return;
                    }
                }
                Err(text) => {
                    let _ = self.control.send(&Message::InitError { text });
                    return;
                }
            }
        }
    }
}

impl Link {
    /// The link the configuration names. Nothing is connected or read yet.
    pub(crate) fn new(
        config: &EdgeConfig,
        limits: LinkLimits,
        ctx: Arc<Ctx>,
        control: Control,
    ) -> Self {
        let target = match &config.node {
            NodeLinkConfig::Unix { path } => Target::Unix(path.clone()),
            NodeLinkConfig::Tcp { addr, token_file } => Target::Tcp {
                addr: *addr,
                token_file: token_file.clone(),
            },
        };
        Self {
            inner: Arc::new(Inner {
                ctx,
                control,
                target,
                chain: config.chain.name(),
                limits,
                idle: Mutex::new(Vec::new()),
                inflight: Mutex::new(0),
                inflight_freed: Condvar::new(),
                token: Mutex::new(None),
                next_id: AtomicU64::new(1),
                serving: Mutex::new(false),
                changed: Condvar::new(),
                interrupted: AtomicBool::new(false),
                warned_chain: AtomicBool::new(false),
                warned_credentials: AtomicBool::new(false),
            }),
        }
    }

    /// Starts the probe, which makes `calls` when the node serves. Until it reports the node, every call is answered
    /// `NotServing`.
    pub(crate) fn start_probe(&self, calls: StartCalls) -> io::Result<()> {
        let inner = Arc::clone(&self.inner);
        thread::Builder::new()
            .name("nodeprobe".to_owned())
            .spawn(move || inner.probe_loop(calls))
            .map(drop)
    }
}

impl NodeLink for Link {
    fn call(&self, call: &NodeCall<'_>) -> Result<Outcome, LinkFault> {
        let inner = &*self.inner;
        if !inner.is_serving() {
            return Err(LinkFault::NotServing);
        }
        let mut permit = inner.acquire();
        match inner.exchange(call, &mut permit, false) {
            // TR-016: a wait call that the shutdown ended is answered from the node's tip.
            Err(LinkFault::ShuttingDown) if call.method.starts_with("waitfor") => {
                drop(permit);
                inner
                    .chain_info(false)
                    .as_deref()
                    .and_then(tip_of)
                    .map(Outcome::Result)
                    .ok_or(LinkFault::ShuttingDown)
            }
            answer => answer,
        }
    }

    fn interrupt(&self) {
        self.inner.interrupted.store(true, Ordering::Release);
        // Under the lock, so that a thread about to wait sees the flag or the wake-up.
        let _guard = lock(&self.inner.serving);
        self.inner.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TR-082: the framing of a forwarded call, and the product's numbers (TR-101 to TR-103).
    #[test]
    fn the_request_and_the_limits() {
        assert_eq!(
            request_body("7", "getblockhash", b"[0]"),
            b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"getblockhash\",\"params\":[0]}"
        );
        assert_eq!(
            request_body("18446744073709551615", "rpc.discover", b"[]"),
            b"{\"jsonrpc\":\"2.0\",\"id\":18446744073709551615,\"method\":\"rpc.discover\",\"params\":[]}"
        );
        let limits = LinkLimits::default();
        assert_eq!(limits.inflight, 8);
        assert_eq!(limits.admit_deadline, Duration::from_secs(30));
        assert_eq!(limits.pool_max, 16);
        assert_eq!(limits.idle_retire, Duration::from_secs(20));
        assert_eq!(limits.reply_timeout, Duration::from_secs(900));
        assert_eq!(limits.reply_max, 256 << 20);
        assert_eq!(limits.probe_interval, Duration::from_secs(1));
        assert_eq!(
            (BACKOFF_START, BACKOFF_MAX),
            (Duration::from_millis(50), Duration::from_secs(1))
        );
    }

    fn result(body: &str, id: &str) -> Option<String> {
        match splice(body.as_bytes().to_vec(), id)? {
            Outcome::Result(bytes) => Some(String::from_utf8(bytes).unwrap()),
            Outcome::Error(_) => panic!("an error: {body}"),
        }
    }

    fn error(body: &str, id: &str) -> Option<(String, i32)> {
        match splice(body.as_bytes().to_vec(), id)? {
            Outcome::Error(error) => Some((String::from_utf8(error.json).unwrap(), error.code)),
            Outcome::Result(_) => panic!("a result: {body}"),
        }
    }

    /// TR-084: the bytes of `result` and of `error` are the node's, whatever their spacing, key
    /// order, numbers and escapes; the node's replies are those of
    /// `rbitcoin:crates/rbitcoin-rpc/src/server.rs:1156-1185`.
    #[test]
    fn the_nodes_bytes_are_cut_out_unchanged() {
        assert_eq!(
            result("{\"jsonrpc\":\"2.0\",\"result\":106,\"id\":1}\n", "1").as_deref(),
            Some("106")
        );
        let odd = "{ \"b\" : [ 1.50 , -0 , 1e400 , 12345678901234567890123 ] ,\t\"a\":\"\\u00e9\\/\\ud83d\\udd11\" }";
        assert_eq!(
            result(
                &format!(" {{\"id\": 42 ,\"result\":  {odd}  ,\"jsonrpc\":\"2.0\"}} \n"),
                "42"
            )
            .as_deref(),
            Some(odd)
        );
        for value in ["null", "\"\"", "[]", "{}", "false", "0.00000001"] {
            let body = format!("{{\"jsonrpc\":\"2.0\",\"result\":{value},\"id\":9}}");
            assert_eq!(result(&body, "9").as_deref(), Some(value));
            // The version 1 shape, with a null error, is a result too.
            let body = format!("{{\"result\":{value},\"error\":null,\"id\":9}}");
            assert_eq!(result(&body, "9").as_deref(), Some(value));
        }

        let node_error = "{\"code\":-8,\"message\":\"Block height out of range\"}";
        assert_eq!(
            error(
                &format!("{{\"jsonrpc\":\"2.0\",\"error\":{node_error},\"id\":3}}"),
                "3"
            ),
            Some((node_error.to_owned(), -8))
        );
        let spaced = "{ \"message\" : \"m\\n\" , \"data\":[1,{}] , \"code\" : -32601 }";
        assert_eq!(
            error(
                &format!("{{\"result\":null,\"error\":{spaced},\"id\":3}}"),
                "3"
            ),
            Some((spaced.to_owned(), -32601))
        );
    }

    /// TR-106: anything that is not the JSON-RPC reply to this call.
    #[test]
    fn a_reply_that_is_not_this_calls_is_refused() {
        for body in [
            "",
            "<html>this is not JSON</html>\n",
            "[{\"jsonrpc\":\"2.0\",\"result\":1,\"id\":1}]",
            "1",
            "{}",
            // another id, an id of another type, no id
            "{\"jsonrpc\":\"2.0\",\"result\":1,\"id\":2}",
            "{\"jsonrpc\":\"2.0\",\"result\":1,\"id\":\"1\"}",
            "{\"jsonrpc\":\"2.0\",\"result\":1,\"id\":1.0}",
            "{\"jsonrpc\":\"2.0\",\"result\":1,\"id\":null}",
            "{\"jsonrpc\":\"2.0\",\"result\":1}",
            // neither member
            "{\"jsonrpc\":\"2.0\",\"id\":1}",
            // an error that is no object, or has no integer code
            "{\"jsonrpc\":\"2.0\",\"error\":\"boom\",\"id\":1}",
            "{\"jsonrpc\":\"2.0\",\"error\":[],\"id\":1}",
            "{\"jsonrpc\":\"2.0\",\"error\":{\"message\":\"m\"},\"id\":1}",
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":\"-1\",\"message\":\"m\"},\"id\":1}",
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":1.5,\"message\":\"m\"},\"id\":1}",
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":3000000000,\"message\":\"m\"},\"id\":1}",
        ] {
            assert!(splice(body.as_bytes().to_vec(), "1").is_none(), "{body}");
        }
    }

    /// TR-016 and LA-067: what is read of the node's `getblockchaininfo`
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:93`).
    #[test]
    fn the_tip_and_the_chain_of_the_nodes_chain_state() {
        let info = br#"{"bestblockhash":"00ab","blocks": 106 ,"chain":"regtest","warnings":[]}"#;
        assert_eq!(
            tip_of(info).as_deref(),
            Some(&b"{\"hash\":\"00ab\",\"height\":106}"[..])
        );
        assert_eq!(chain_of(info).as_deref(), Some(&b"regtest"[..]));
        assert_eq!(
            chain_of(br#"{"chain":"main"}"#).as_deref(),
            Some(&b"main"[..])
        );
        for other in [
            &br#"{"chain":7,"blocks":"1","bestblockhash":1}"#[..],
            b"[]",
            b"{}",
            b"x",
        ] {
            assert_eq!(chain_of(other), None);
            assert_eq!(tip_of(other), None);
        }
    }

    /// TR-100: a token is the file's content without the whitespace around it, and only bytes
    /// that can stand in a header line.
    #[test]
    fn a_token_is_trimmed_and_checked() {
        assert_eq!(token_of(b"abc123\n").as_deref(), Some(&b"abc123"[..]));
        assert_eq!(
            token_of(b"  t-0_k.en \r\n").as_deref(),
            Some(&b"t-0_k.en"[..])
        );
        for bad in [
            &b""[..],
            b"\n",
            b"two words",
            b"line\r\nX-Injected: 1",
            b"t\x00",
            b"t\xff",
        ] {
            assert_eq!(token_of(bad), None);
        }
    }
}
