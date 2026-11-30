//! Blocking helpers over a `UnixStream`, for the launcher's threads and for tests. The edge drives
//! [`Decoder`] from its own event loop instead.

use std::error::Error;
use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use crate::frame::{DecodeError, Decoder, EncodeError};
use crate::message::Message;

/// How many bytes one read asks for.
const READ_CHUNK: usize = 16 * 1024;

/// Why no message was read.
#[derive(Debug)]
pub enum RecvError {
    /// The peer closed the channel between two frames.
    Closed,
    /// The time ran out. Nothing is lost: bytes that came are kept, and a later call goes on from
    /// there.
    TimedOut,
    /// The peer sent something that is not a message of this build, or closed inside a frame
    /// ([`DecodeError::Truncated`]). The channel is dead.
    Decode(DecodeError),
    /// The read failed.
    Io(io::Error),
}

impl fmt::Display for RecvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("control channel closed"),
            Self::TimedOut => f.write_str("timed out waiting for a control message"),
            Self::Decode(error) => error.fmt(f),
            Self::Io(error) => write!(f, "control channel read: {error}"),
        }
    }
}

impl Error for RecvError {}

/// Why a message was not written.
#[derive(Debug)]
pub enum SendError {
    /// The message does not fit a frame. Nothing was written.
    Encode(EncodeError),
    /// The write failed; `BrokenPipe` means the peer is gone. Part of a frame may have been written,
    /// so the channel is dead.
    Io(io::Error),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode(error) => error.fmt(f),
            Self::Io(error) => write!(f, "control channel write: {error}"),
        }
    }
}

impl Error for SendError {}

/// Writes one message. Blocks until the whole frame is in the socket.
///
/// One writer at a time per channel: two threads that write at once can interleave their frames. A
/// reader on a clone of the stream (`UnixStream::try_clone`) does not disturb it.
pub fn write_message(mut stream: &UnixStream, message: &Message) -> Result<(), SendError> {
    let frame = message.encode().map_err(SendError::Encode)?;
    stream.write_all(&frame).map_err(SendError::Io)
}

/// Reads messages from one end of a channel. It owns the receive state: bytes of a later frame that
/// arrived with an earlier one stay here between calls, so one channel has one reader.
#[derive(Debug)]
pub struct MessageReader {
    stream: UnixStream,
    decoder: Decoder,
}

impl MessageReader {
    /// A reader that accepts payloads of at most `max_frame_len` bytes:
    /// [`CHILD_FRAME_LIMIT`](crate::CHILD_FRAME_LIMIT) in the launcher,
    /// [`MAX_FRAME_LEN`](crate::MAX_FRAME_LEN) in a child.
    pub fn new(stream: UnixStream, max_frame_len: usize) -> Self {
        Self {
            stream,
            decoder: Decoder::new(max_frame_len),
        }
    }

    /// Reads one message. With `timeout`, gives up with [`RecvError::TimedOut`] once that long has
    /// passed without a complete message; without, waits for as long as it takes.
    ///
    /// The timeout is set on the socket (`SO_RCVTIMEO`), which clones of the stream share.
    pub fn read_message(&mut self, timeout: Option<Duration>) -> Result<Message, RecvError> {
        // An instant too far away to represent is no deadline.
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            if let Some(message) = self.decoder.next_message().map_err(RecvError::Decode)? {
                return Ok(message);
            }
            let wait = match deadline {
                None => None,
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(RecvError::TimedOut);
                    }
                    Some(left)
                }
            };
            self.stream.set_read_timeout(wait).map_err(RecvError::Io)?;
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    return Err(match self.decoder.end_of_stream() {
                        Ok(()) => RecvError::Closed,
                        Err(error) => RecvError::Decode(error),
                    });
                }
                Ok(n) => self.decoder.feed(chunk.get(..n).unwrap_or_default()),
                // The socket's timeout ran out (either kind, depending on the platform) or a signal
                // came: the deadline is checked at the top of the loop.
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(RecvError::Io(error)),
            }
        }
    }
}
