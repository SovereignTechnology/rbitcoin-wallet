//! Blocking helpers over a `UnixStream`. The reader that also takes descriptors is
//! [`LinkReader`](crate::LinkReader).

use std::error::Error;
use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use crate::frame::{CHILD_FRAME_LIMIT, DecodeError, Decoder, EncodeError, HEADER_LEN};
use crate::message::Message;

/// How many bytes one read asks for.
pub(crate) const READ_CHUNK: usize = 16 * 1024;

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
    /// A message came without the descriptor it needs, or a descriptor came with no message that has
    /// one ([`LinkReader`](crate::LinkReader)). The channel is dead.
    Descriptor,
    /// The read failed.
    Io(io::Error),
}

impl fmt::Display for RecvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("control channel closed"),
            Self::TimedOut => f.write_str("timed out waiting for a control message"),
            Self::Decode(error) => error.fmt(f),
            Self::Descriptor => f.write_str("a control message and its descriptor do not match"),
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

/// [`write_message`] of a child to the launcher, which takes no more than [`CHILD_FRAME_LIMIT`] from a child and ends with
/// everything when more comes (`spec/06-security.md` SE-017). A message can hold what a client gave, as the name of a
/// wallet does: one that is too long is an error here, and nothing is written.
pub fn write_to_launcher(mut stream: &UnixStream, message: &Message) -> Result<(), SendError> {
    let frame = message.encode().map_err(SendError::Encode)?;
    let len = frame.len().saturating_sub(HEADER_LEN);
    if len > CHILD_FRAME_LIMIT {
        return Err(SendError::Encode(EncodeError::TooLarge {
            len,
            max: CHILD_FRAME_LIMIT,
        }));
    }
    stream.write_all(&frame).map_err(SendError::Io)
}

/// Writes one message if the socket takes the whole frame at once, and waits for nothing: `Ok(false)` when it does
/// not, after which the channel is broken, as a part of the frame may be in it. It is for the answer to a question the
/// peer asked: a peer that reads its channel always has room for that (`spec/06-security.md` SE-024).
pub fn write_message_now(stream: &UnixStream, message: &Message) -> Result<bool, SendError> {
    let frame = message.encode().map_err(SendError::Encode)?;
    write_frame_now(stream, &frame).map_err(SendError::Io)
}

/// Writes a frame if the socket takes all of it at once: [`write_message_now`].
pub(crate) fn write_frame_now(stream: &UnixStream, frame: &[u8]) -> io::Result<bool> {
    use rustix::net::{SendFlags, send};
    loop {
        match send(stream, frame, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
            Ok(sent) => return Ok(sent == frame.len()),
            Err(rustix::io::Errno::AGAIN) => return Ok(false),
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// What the end of the stream means for who reads it: the peer closed between two frames, or inside one.
pub(crate) fn end_of(decoder: &Decoder) -> RecvError {
    match decoder.end_of_stream() {
        Ok(()) => RecvError::Closed,
        Err(error) => RecvError::Decode(error),
    }
}

/// One message from `stream` and what `decoder` already holds, by `read`, which reads once. The body of
/// [`MessageReader::read_message`] and of [`LinkReader::read_message`](crate::LinkReader::read_message).
pub(crate) fn next_message(
    stream: &UnixStream,
    decoder: &mut Decoder,
    timeout: Option<Duration>,
    read: impl FnMut(&UnixStream, &mut [u8]) -> Result<usize, RecvError>,
) -> Result<Message, RecvError> {
    next_of(stream, decoder, timeout, Decoder::next_message, read)
}

/// [`next_message`] for a channel with messages of its own: `take` has the decoder give one.
pub(crate) fn next_of<M>(
    stream: &UnixStream,
    decoder: &mut Decoder,
    timeout: Option<Duration>,
    take: impl Fn(&mut Decoder) -> Result<Option<M>, DecodeError>,
    mut read: impl FnMut(&UnixStream, &mut [u8]) -> Result<usize, RecvError>,
) -> Result<M, RecvError> {
    // An instant too far away to represent is no deadline.
    let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        if let Some(message) = take(decoder).map_err(RecvError::Decode)? {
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
        stream.set_read_timeout(wait).map_err(RecvError::Io)?;
        match read(stream, &mut chunk) {
            Ok(0) => return Err(end_of(decoder)),
            Ok(n) => decoder.feed(chunk.get(..n).unwrap_or_default()),
            // The socket's timeout ran out (either kind, depending on the platform) or a signal
            // came: the deadline is checked at the top of the loop.
            Err(RecvError::Io(error))
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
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
        next_message(
            &self.stream,
            &mut self.decoder,
            timeout,
            |mut stream, chunk| stream.read(chunk).map_err(RecvError::Io),
        )
    }
}
