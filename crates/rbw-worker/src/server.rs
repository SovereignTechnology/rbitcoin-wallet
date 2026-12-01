//! The process's end: one thread reads calls, a fixed number of threads run them.

use std::fmt;
use std::io;
use std::net::Shutdown;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc::{Receiver, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::thread;

use rbw_rpc_model::{RpcError, RpcErrorCode};

use crate::frame::{
    Call, FrameError, Incoming, MAX_CALL_LEN, Reply, read_incoming, read_payload, reply_frame,
    write_frame,
};

/// What a process does with a call. Called from several threads at once.
pub trait Handler: Sync {
    /// The JSON text of the result, or the error Core would throw.
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError>;

    /// Runs once on each thread that calls [`Handler::call`], before its first call.
    fn thread_started(&self) {}

    /// The peer is stopping, or is gone: a call in progress that takes long is to end. Called while others run, perhaps
    /// more than once, and perhaps by calls still to come.
    fn interrupt(&self) {}
}

impl<F: Fn(&Call) -> Result<Vec<u8>, RpcError> + Sync> Handler for F {
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        self(call)
    }
}

/// Why [`serve`] ended other than by the peer's closing.
#[derive(Debug)]
pub enum ServeError {
    /// A thread could not be started.
    Thread(io::Error),
    /// The peer sent something that is no call, or the socket failed.
    Frame(FrameError),
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Thread(error) => write!(f, "cannot start a thread: {error}"),
            Self::Frame(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ServeError {}

/// Serves the calls that come over `stream` on `threads` threads, until the peer closes it, and returns once
/// the calls in progress have ended. With every thread busy one more call is read and then nothing, an interruption
/// included: a peer that makes no more calls at once than there are threads is always heard.
///
/// A reply that cannot be written is dropped: the peer is gone, which the reading finds out.
pub fn serve(
    stream: &UnixStream,
    threads: NonZeroUsize,
    handler: &impl Handler,
) -> Result<(), ServeError> {
    let (sender, receiver) = sync_channel::<(u64, Call)>(0);
    let receiver = Mutex::new(receiver);
    let writing = Mutex::new(stream);
    thread::scope(|scope| {
        for n in 0..threads.get() {
            let spawned = thread::Builder::new()
                .name(format!("rbw-worker-{n}"))
                .spawn_scoped(scope, || {
                    handler.thread_started();
                    while let Some((id, call)) = next(&receiver) {
                        let reply = run(handler, &call);
                        drop(call);
                        answer(&writing, id, &reply);
                    }
                });
            if let Err(error) = spawned {
                // Dropping the sender ends the threads that were started.
                drop(sender);
                return Err(ServeError::Thread(error));
            }
        }
        let mut reading = stream;
        loop {
            let read = read_payload(&mut reading, MAX_CALL_LEN)
                .and_then(|payload| payload.map(|payload| read_incoming(&payload)).transpose());
            match read {
                Ok(Some(Incoming::Call(id, call))) => {
                    // The receiver is in this function: there is always somebody to take it.
                    let _ = sender.send((id, call));
                }
                Ok(Some(Incoming::Interrupt)) => handler.interrupt(),
                Ok(None) => {
                    handler.interrupt();
                    return Ok(());
                }
                Err(error) => {
                    handler.interrupt();
                    // Nothing more is read, so the peer's calls would wait for ever.
                    let _ = stream.shutdown(Shutdown::Both);
                    return Err(ServeError::Frame(error));
                }
            }
        }
    })
}

/// The next call, or none once the reader is gone.
fn next(receiver: &Mutex<Receiver<(u64, Call)>>) -> Option<(u64, Call)> {
    receiver
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .recv()
        .ok()
}

fn run(handler: &impl Handler, call: &Call) -> Reply {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| handler.call(call)))
        .unwrap_or_else(|_| Err(RpcError::new(RpcErrorCode::InternalError, "Internal error")));
    match outcome {
        Ok(json) => Reply::Result(json),
        Err(error) => Reply::Error {
            code: error.code.code(),
            message: error.message,
        },
    }
}

fn answer(writing: &Mutex<&UnixStream>, id: u64, reply: &Reply) {
    let frame = reply_frame(id, reply).or_else(|_| {
        let error = RpcError::new(RpcErrorCode::MiscError, "The result is too long");
        reply_frame(
            id,
            &Reply::Error {
                code: error.code.code(),
                message: error.message,
            },
        )
    });
    if let Ok(frame) = frame {
        let mut stream = writing.lock().unwrap_or_else(PoisonError::into_inner);
        if write_frame(&mut *stream, &frame).is_err() {
            // Part of it may be in the socket: nothing can follow.
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}
