//! The edge's end: many threads call over one connection, and a thread hands each reply to its caller.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, ErrorKind, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use crate::frame::{
    Call, FrameError, MAX_REPLY_LEN, Reply, call_frame, interrupt_frame, read_payload, read_reply,
};

/// How often it is looked whether another caller has written its call.
const WRITING_PAUSE: Duration = Duration::from_millis(5);

/// How long a process has to take an interruption.
const INTERRUPTED: Duration = Duration::from_secs(1);

/// How long one write blocks at most when its caller does not wait without end, and how much it writes: a write that goes
/// on for as long as the process takes a little now and then would not see that the time is up.
const STEP: Duration = Duration::from_millis(100);
const PIECE: usize = 32 << 10;

/// How many calls may be without a reply when one more comes whose caller may give it up. A call that was given up is kept in
/// mind until its reply came, and a process that takes every call and answers none would fill the memory with them.
const UNANSWERED: usize = 1024;

/// Why a call has no reply. Nothing says whether it ran, but of a call that was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallError {
    /// The call does not fit in a frame. It was not sent.
    TooLong,
    /// The process did not begin to take the call for as long as its caller waited ([`Client::begin_within`],
    /// [`Client::begin_while`]), or has too many that it did not answer. It was not sent.
    NotTaken,
    /// The connection is gone: the process ended, sent something that is no reply, or was let go with
    /// [`Client::close`].
    Gone,
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "the call is too long",
            Self::NotTaken => "the process does not take calls",
            Self::Gone => "the connection is gone",
        })
    }
}

impl std::error::Error for CallError {}

/// The calls that wait for their replies.
#[derive(Debug, Default)]
struct Waiting {
    next_id: u64,
    /// `None` once the connection is gone.
    replies: Option<HashMap<u64, SyncSender<Reply>>>,
}

#[derive(Debug)]
struct Shared {
    /// For writing, one frame at a time. `None` after a write that failed: part of a frame may be in the
    /// socket.
    writing: Mutex<Option<Writer>>,
    /// The same socket, to end it without waiting for a writer.
    stream: UnixStream,
    waiting: Mutex<Waiting>,
}

/// Every structure guarded here is consistent at each step.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// Ends the connection: every caller that waits is answered [`CallError::Gone`], and so is every later one.
    fn end(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        lock(&self.waiting).replies = None;
    }
}

/// For how long a caller waits until the process takes its call.
#[derive(Clone, Copy, Default)]
struct Patience<'a> {
    until: Option<Instant>,
    called_off: Option<&'a dyn Fn() -> bool>,
}

impl Patience<'_> {
    fn is_endless(&self) -> bool {
        self.until.is_none() && self.called_off.is_none()
    }

    fn is_called_off(&self) -> bool {
        self.called_off.is_some_and(|called_off| called_off())
    }

    fn is_over(&self) -> bool {
        self.until.is_some_and(|until| Instant::now() >= until) || self.is_called_off()
    }

    /// How long the next write may block, and never not at all: a process that reads gets a call whose time is up.
    fn step(&self) -> Option<Duration> {
        if self.is_endless() {
            return None;
        }
        let left = self.until.map_or(STEP, |until| {
            until.saturating_duration_since(Instant::now()).min(STEP)
        });
        Some(left.max(Duration::from_millis(1)))
    }
}

/// How much of a frame the process took while its caller waited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taken {
    Nothing,
    Part,
    All,
}

/// The end that is written to.
struct Writer {
    stream: UnixStream,
    /// What is left of a frame that the process took a part of, and whose caller waits no longer. It goes before
    /// everything else: nothing tells the process where a frame begins but the end of the one before.
    rest: Vec<u8>,
}

/// Without the bytes: a call's arguments can be secret, and [`Call`] does not show them either.
impl fmt::Debug for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer")
            .field("rest", &format_args!("<{} bytes>", self.rest.len()))
            .finish_non_exhaustive()
    }
}

impl Writer {
    fn write(&mut self, frame: &[u8], patience: &Patience<'_>) -> io::Result<Taken> {
        let taken = push(&mut self.stream, &self.rest, patience)?;
        self.rest.drain(..taken);
        if !self.rest.is_empty() {
            return Ok(Taken::Nothing);
        }
        self.rest = Vec::new();
        let taken = push(&mut self.stream, frame, patience)?;
        Ok(match frame.get(taken..) {
            Some([]) | None => Taken::All,
            Some(_) if taken == 0 => Taken::Nothing,
            Some(rest) => {
                self.rest = rest.to_vec();
                Taken::Part
            }
        })
    }
}

/// Writes to a process that may have stopped reading. The answer is how many bytes it took.
fn push(stream: &mut UnixStream, bytes: &[u8], patience: &Patience<'_>) -> io::Result<usize> {
    let mut taken: usize = 0;
    while let Some(left) = bytes.get(taken..).filter(|left| !left.is_empty()) {
        // Of a call whose time is up it is tried once whether the process takes it. One that is called off is not sent.
        let is_over = if taken == 0 {
            patience.is_called_off()
        } else {
            patience.is_over()
        };
        if is_over {
            break;
        }
        let step = patience.step();
        let piece = match step {
            None => left,
            Some(_) => left.get(..PIECE).unwrap_or(left),
        };
        stream.set_write_timeout(step)?;
        match stream.write(piece) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(written) => taken = taken.saturating_add(written),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if patience.is_over() {
                    break;
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(taken)
}

/// Has a thread write what is left of a frame, for a caller that waits no longer. `false`: there is none.
fn finish(shared: &Arc<Shared>) -> bool {
    let shared = Arc::clone(shared);
    let finishing = move || {
        let mut writing = lock(&shared.writing);
        let Some(writer) = writing.as_mut() else {
            return;
        };
        if writer.write(&[], &Patience::default()).is_err() {
            *writing = None;
            drop(writing);
            shared.end();
        }
    };
    thread::Builder::new()
        .name("rbw-worker-rest".into())
        .spawn(finishing)
        .is_ok()
}

/// The edge's end of the connection to one process.
#[derive(Debug, Clone)]
pub struct Client {
    shared: Arc<Shared>,
}

/// A call that was sent. Dropping it gives the call up: the process goes on with it, and its reply is for nobody.
#[derive(Debug)]
pub struct Pending {
    receiver: Receiver<Reply>,
}

impl Pending {
    /// Waits for the reply, for as long as it takes.
    pub fn wait(self) -> Result<Reply, CallError> {
        self.receiver.recv().map_err(|_| CallError::Gone)
    }

    /// Waits for the reply no longer than this. `None`: it has not come, and can still.
    pub fn wait_for(&self, time: Duration) -> Option<Result<Reply, CallError>> {
        match self.receiver.recv_timeout(time) {
            Ok(reply) => Some(Ok(reply)),
            Err(RecvTimeoutError::Disconnected) => Some(Err(CallError::Gone)),
            Err(RecvTimeoutError::Timeout) => None,
        }
    }
}

impl Client {
    /// Takes the connection and starts the thread that reads from it.
    pub fn new(stream: UnixStream) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            writing: Mutex::new(Some(Writer {
                stream: stream.try_clone()?,
                rest: Vec::new(),
            })),
            stream: stream.try_clone()?,
            waiting: Mutex::new(Waiting {
                next_id: 1,
                replies: Some(HashMap::new()),
            }),
        });
        let client = Self {
            shared: Arc::clone(&shared),
        };
        thread::Builder::new()
            .name("rbw-worker-link".into())
            .spawn(move || {
                // Whatever ended the reading, the callers are told; the launcher learns of a process that
                // ended from its exit.
                let _ = read_replies(&shared, stream);
                shared.end();
            })?;
        Ok(client)
    }

    /// Makes a call and waits for its reply, for as long as it takes.
    pub fn call(&self, call: &Call) -> Result<Reply, CallError> {
        self.begin(call)?.wait()
    }

    /// Makes a call and does not wait for its reply.
    pub fn begin(&self, call: &Call) -> Result<Pending, CallError> {
        self.start(call, &Patience::default())
    }

    /// Makes a call to a process that may not read any more, and does not wait for its reply. A process that does not
    /// begin to take the call within `time` does not get it. One that has taken a part of it by then gets the rest when it
    /// reads on, and the caller has not waited for that.
    pub fn begin_within(&self, call: &Call, time: Duration) -> Result<Pending, CallError> {
        self.begin_while(call, Instant::now().checked_add(time), None)
    }

    /// [`Client::begin_within`] until an instant, or until `called_off` says so, which is asked again and again. With
    /// neither it is [`Client::begin`].
    pub fn begin_while(
        &self,
        call: &Call,
        until: Option<Instant>,
        called_off: Option<&dyn Fn() -> bool>,
    ) -> Result<Pending, CallError> {
        self.start(call, &Patience { until, called_off })
    }

    fn start(&self, call: &Call, patience: &Patience<'_>) -> Result<Pending, CallError> {
        let (sender, receiver) = sync_channel(1);
        let id = {
            let mut waiting = lock(&self.shared.waiting);
            let id = waiting.next_id;
            waiting.next_id = id.wrapping_add(1);
            let replies = waiting.replies.as_mut().ok_or(CallError::Gone)?;
            if !patience.is_endless() && replies.len() >= UNANSWERED {
                return Err(CallError::NotTaken);
            }
            replies.insert(id, sender);
            id
        };
        let sent = call_frame(id, call)
            .map_err(|_| CallError::TooLong)
            .and_then(|frame| self.send(&frame, patience));
        if let Err(error) = sent {
            if let Some(replies) = &mut lock(&self.shared.waiting).replies {
                replies.remove(&id);
            }
            return Err(error);
        }
        Ok(Pending { receiver })
    }

    fn send(&self, frame: &[u8], patience: &Patience<'_>) -> Result<(), CallError> {
        let mut writing = lock_while(&self.shared.writing, patience).ok_or(CallError::NotTaken)?;
        let writer = writing.as_mut().ok_or(CallError::Gone)?;
        match writer.write(frame, patience) {
            Ok(Taken::All) => return Ok(()),
            Ok(Taken::Nothing) => return Err(CallError::NotTaken),
            // The call is on its way.
            Ok(Taken::Part) if finish(&self.shared) => return Ok(()),
            Ok(Taken::Part) | Err(_) => {}
        }
        *writing = None;
        drop(writing);
        self.shared.end();
        Err(CallError::Gone)
    }

    /// Says that the calls in progress are to end ([`crate::Handler::interrupt`]). They are answered as always, and others
    /// can follow. A connection that is gone has nothing to end, and a process that takes nothing is not waited for.
    pub fn interrupt(&self) {
        if let Ok(frame) = interrupt_frame() {
            let patience = Patience {
                until: Instant::now().checked_add(INTERRUPTED),
                called_off: None,
            };
            let _ = self.send(&frame, &patience);
        }
    }

    /// Ends the connection. Calls that wait are answered [`CallError::Gone`]; the process reads the end of
    /// the stream.
    pub fn close(&self) {
        self.shared.end();
    }
}

/// [`lock`] for one who does not wait without end: std has no such lock.
fn lock_while<'a, T>(mutex: &'a Mutex<T>, patience: &Patience<'_>) -> Option<MutexGuard<'a, T>> {
    if patience.is_endless() {
        return Some(lock(mutex));
    }
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(error)) => return Some(error.into_inner()),
            Err(TryLockError::WouldBlock) if patience.is_over() => return None,
            Err(TryLockError::WouldBlock) => thread::sleep(WRITING_PAUSE),
        }
    }
}

/// Hands out replies until the connection ends. A reply to no call ends it too: the peer is not what it should
/// be, or has lost count.
fn read_replies(shared: &Shared, mut stream: UnixStream) -> Result<(), FrameError> {
    while let Some(payload) = read_payload(&mut stream, MAX_REPLY_LEN)? {
        let (id, reply) = read_reply(&payload)?;
        drop(payload);
        let sender = lock(&shared.waiting)
            .replies
            .as_mut()
            .and_then(|replies| replies.remove(&id))
            .ok_or(FrameError::Malformed)?;
        // The caller waits for this, unless it gave the call up or its thread died.
        let _ = sender.try_send(reply);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::frame::{read_call, reply_frame, write_frame};

    fn call(method: &str) -> Call {
        Call {
            method: method.as_bytes().to_vec(),
            user: Vec::new(),
            peer: None,
            wallet: None,
            file: None,
            params: b"[]".to_vec(),
        }
    }

    /// The next call that the process has: its id, and what it calls.
    fn next(process: &mut UnixStream) -> (u64, Vec<u8>) {
        let payload = read_payload(process, 1 << 20).unwrap().unwrap();
        let (id, call) = read_call(&payload).unwrap();
        (id, call.method)
    }

    /// A process that takes every call and answers none: the calls that were given up have an end, and nobody is refused who
    /// waits for as long as it takes. Each reply makes room for another call.
    #[test]
    fn calls_without_a_reply_have_a_limit() {
        let (edge, mut process) = UnixStream::pair().unwrap();
        let client = Client::new(edge).unwrap();
        let call = call("m");
        let long = Duration::from_secs(60);
        for _ in 0..UNANSWERED {
            drop(client.begin_within(&call, long).unwrap());
            next(&mut process);
        }
        let refused = client.begin_within(&call, long);
        assert_eq!(refused.unwrap_err(), CallError::NotTaken);
        let waits = client.begin(&call).unwrap();
        let (last, _) = next(&mut process);
        // Two replies, since that one is beyond the limit: to one that was given up, and to the one that waits.
        for id in [1, last] {
            let reply = reply_frame(id, &Reply::Result(b"null".to_vec())).unwrap();
            write_frame(&mut process, &reply).unwrap();
        }
        assert_eq!(waits.wait(), Ok(Reply::Result(b"null".to_vec())));
        client.begin_within(&call, long).unwrap();
        let refused = client.begin_within(&call, long);
        assert_eq!(refused.unwrap_err(), CallError::NotTaken);
    }

    /// One that is called off before the first byte of it is written is not sent, though the process would take it.
    #[test]
    fn a_call_that_is_called_off_at_once() {
        let (edge, mut process) = UnixStream::pair().unwrap();
        let client = Client::new(edge).unwrap();
        let refused = client.begin_while(&call("refused"), None, Some(&|| true));
        assert_eq!(refused.unwrap_err(), CallError::NotTaken);
        // A time that is up is another thing: such a call is sent when the process reads.
        client.begin_within(&call("late"), Duration::ZERO).unwrap();
        assert_eq!(next(&mut process).1, b"late");
    }
}
