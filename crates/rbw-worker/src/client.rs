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
    write_frame,
};

/// How often it is looked whether another caller has written its call.
const WRITING_PAUSE: Duration = Duration::from_millis(5);

/// How long a process has to take an interruption.
const INTERRUPTED: Duration = Duration::from_secs(1);

/// How long a process may take none of a frame that it took the beginning of.
const STUCK: Duration = Duration::from_secs(30);

/// Why a call has no reply. Nothing says whether it ran, but of a call that was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallError {
    /// The call does not fit in a frame. It was not sent.
    TooLong,
    /// The process did not take the call in time ([`Client::begin_within`]). It was not sent.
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
    writing: Mutex<Option<UnixStream>>,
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
            writing: Mutex::new(Some(stream.try_clone()?)),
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
        self.start(call, None)
    }

    /// Makes a call to a process that may not read any more, and does not wait for its reply. A process that does not
    /// begin to take the call within `time` does not get it.
    pub fn begin_within(&self, call: &Call, time: Duration) -> Result<Pending, CallError> {
        self.start(call, Instant::now().checked_add(time))
    }

    fn start(&self, call: &Call, until: Option<Instant>) -> Result<Pending, CallError> {
        let (sender, receiver) = sync_channel(1);
        let id = {
            let mut waiting = lock(&self.shared.waiting);
            let id = waiting.next_id;
            waiting.next_id = id.wrapping_add(1);
            let replies = waiting.replies.as_mut().ok_or(CallError::Gone)?;
            replies.insert(id, sender);
            id
        };
        let sent = call_frame(id, call)
            .map_err(|_| CallError::TooLong)
            .and_then(|frame| self.send(&frame, until));
        if let Err(error) = sent {
            if let Some(replies) = &mut lock(&self.shared.waiting).replies {
                replies.remove(&id);
            }
            return Err(error);
        }
        Ok(Pending { receiver })
    }

    fn send(&self, frame: &[u8], until: Option<Instant>) -> Result<(), CallError> {
        let mut writing = match until {
            None => lock(&self.shared.writing),
            Some(until) => lock_until(&self.shared.writing, until).ok_or(CallError::NotTaken)?,
        };
        let stream = writing.as_mut().ok_or(CallError::Gone)?;
        let written = match until {
            None => write_frame(stream, frame).map(|()| true).ok(),
            Some(until) => write_until(stream, frame, until).ok(),
        };
        match written {
            Some(true) => Ok(()),
            Some(false) => Err(CallError::NotTaken),
            None => {
                *writing = None;
                drop(writing);
                self.shared.end();
                Err(CallError::Gone)
            }
        }
    }

    /// Says that the calls in progress are to end ([`crate::Handler::interrupt`]). They are answered as always, and others
    /// can follow. A connection that is gone has nothing to end, and a process that takes nothing is not waited for.
    pub fn interrupt(&self) {
        if let Ok(frame) = interrupt_frame() {
            let _ = self.send(&frame, Instant::now().checked_add(INTERRUPTED));
        }
    }

    /// Ends the connection. Calls that wait are answered [`CallError::Gone`]; the process reads the end of
    /// the stream.
    pub fn close(&self) {
        self.shared.end();
    }
}

/// [`lock`] for one who does not wait without end: std has no such lock.
fn lock_until<T>(mutex: &Mutex<T>, until: Instant) -> Option<MutexGuard<'_, T>> {
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(error)) => return Some(error.into_inner()),
            Err(TryLockError::WouldBlock) if Instant::now() >= until => return None,
            Err(TryLockError::WouldBlock) => thread::sleep(WRITING_PAUSE),
        }
    }
}

/// Writes one frame to a peer that may have stopped reading. `false`: it took nothing of it until then, and the
/// connection is as it was. A frame it took a part of has to be finished, and a peer that is stuck in one is gone.
fn write_until(stream: &mut UnixStream, frame: &[u8], until: Instant) -> io::Result<bool> {
    let mut left = frame;
    while !left.is_empty() {
        let begun = left.len() < frame.len();
        let time = if begun {
            STUCK
        } else {
            until
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        };
        stream.set_write_timeout(Some(time))?;
        match stream.write(left) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(written) => left = left.get(written..).unwrap_or_default(),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error)
                if !begun
                    && matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                stream.set_write_timeout(None)?;
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
    }
    stream.set_write_timeout(None)?;
    Ok(true)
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
