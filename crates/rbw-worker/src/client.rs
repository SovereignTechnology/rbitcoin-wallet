//! The edge's end: many threads call over one connection, and a thread hands each reply to its caller.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use crate::frame::{
    Call, FrameError, MAX_REPLY_LEN, Reply, call_frame, interrupt_frame, read_payload, read_reply,
    write_frame,
};

/// Why a call has no reply. Nothing says whether it ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallError {
    /// The call does not fit in a frame. It was not sent.
    TooLong,
    /// The connection is gone: the process ended, sent something that is no reply, or was let go with
    /// [`Client::close`].
    Gone,
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "the call is too long",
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
        let (sender, receiver) = sync_channel(1);
        let id = {
            let mut waiting = lock(&self.shared.waiting);
            let id = waiting.next_id;
            waiting.next_id = id.wrapping_add(1);
            let replies = waiting.replies.as_mut().ok_or(CallError::Gone)?;
            replies.insert(id, sender);
            id
        };
        let frame = match call_frame(id, call) {
            Ok(frame) => frame,
            Err(_) => {
                if let Some(replies) = &mut lock(&self.shared.waiting).replies {
                    replies.remove(&id);
                }
                return Err(CallError::TooLong);
            }
        };
        self.send(&frame)?;
        drop(frame);
        receiver.recv().map_err(|_| CallError::Gone)
    }

    fn send(&self, frame: &[u8]) -> Result<(), CallError> {
        let mut writing = lock(&self.shared.writing);
        let stream = writing.as_mut().ok_or(CallError::Gone)?;
        if write_frame(stream, frame).is_err() {
            *writing = None;
            drop(writing);
            self.shared.end();
            return Err(CallError::Gone);
        }
        Ok(())
    }

    /// Says that the calls in progress are to end ([`crate::Handler::interrupt`]). They are answered as always, and others
    /// can follow. A connection that is gone has nothing to end.
    pub fn interrupt(&self) {
        if let Ok(frame) = interrupt_frame() {
            let _ = self.send(&frame);
        }
    }

    /// Ends the connection. Calls that wait are answered [`CallError::Gone`]; the process reads the end of
    /// the stream.
    pub fn close(&self) {
        self.shared.end();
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
        // The caller waits for this, unless its thread died.
        let _ = sender.try_send(reply);
    }
    Ok(())
}
