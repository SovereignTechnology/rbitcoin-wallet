//! The frame around a message, and the decoder that takes frames out of a byte stream.

use std::error::Error;
use std::fmt;

use crate::message::Message;

/// The length prefix: four bytes, the payload's length as a big-endian `u32`.
pub const HEADER_LEN: usize = 4;

/// The largest payload a frame may carry, 16 MiB. A longer one cannot be encoded, and a prefix that
/// announces one ends the channel before a byte of the payload is buffered.
///
/// Why this number. The one large message is the edge's configuration, and its size is the operator's
/// `-rpcauth` and `-rpcwhitelist` entries, which Core does not count. A whitelist entry that names every
/// method of Core 32.1 is about 8 KiB here (176 names, hex doubles them), an `-rpcauth` entry about
/// 300 bytes, so 16 MiB holds two thousand users with full whitelists. A configuration beyond that
/// fails in the launcher with [`EncodeError::TooLarge`] instead of in the child. Nothing else on the
/// control channel is within three orders of magnitude of it: requests and replies of the RPC endpoint
/// never travel here.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// The largest payload the launcher accepts from a child, 256 KiB: pass it to [`Decoder::new`] on the
/// launcher's side.
///
/// A child is the less trusted end: the edge parses bytes from the network. What a child sends is small
/// (bound addresses, an error text, a warning), and a JSON tree costs many times its text in memory, so
/// the launcher does not let a child make it build one from 16 MiB.
pub const CHILD_FRAME_LIMIT: usize = 256 * 1024;

/// A message that cannot be put in a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// The payload is longer than the other end takes: [`MAX_FRAME_LEN`], or [`CHILD_FRAME_LIMIT`] of a child's.
    TooLarge {
        /// The payload's length.
        len: usize,
        /// The limit.
        max: usize,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len, max } => write!(
                f,
                "control message of {len} bytes is over the frame limit of {max}"
            ),
        }
    }
}

impl Error for EncodeError {}

/// What is wrong with one field of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// The object has no member of that name.
    Missing,
    /// The member is of another JSON type than the field's.
    WrongType,
    /// The member is of the right JSON type and does not read as the field: hex of odd length or with
    /// another character, text that is not UTF-8, a number with a sign, a fraction or an exponent or
    /// outside the field's range, a name the enum does not have, an address that does not parse.
    BadValue,
}

/// Why bytes from the peer were refused. Every one of these ends the channel: after a bad frame there
/// is no telling where the next one starts, and the peer is either another build or broken.
///
/// No variant carries a field's value, so an error is safe to log whatever the message held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The length prefix announces a payload longer than the decoder allows.
    FrameTooLarge {
        /// The announced length.
        len: u64,
        /// The decoder's limit.
        max: usize,
    },
    /// The stream, or the slice given to [`Message::decode`], ended inside a frame.
    Truncated {
        /// How many bytes of the frame were there, prefix included.
        have: usize,
    },
    /// [`Message::decode`] only: bytes follow the frame.
    TrailingBytes,
    /// The payload is not what `rbw-json` reads.
    NotJson {
        /// Where in the payload the reader gave up.
        offset: usize,
    },
    /// The payload is JSON and not an object.
    NotAnObject,
    /// The `type` member names no message of this build. The name is cut to 64 bytes.
    UnknownType(String),
    /// A field is absent or unreadable.
    Field {
        /// The field's name on the wire.
        field: &'static str,
        /// What is wrong with it.
        problem: Problem,
    },
    /// An object has a member the message does not have, or one member twice. The name is cut to 64
    /// bytes.
    UnexpectedField(String),
    /// Every field reads, and the payload is still not the bytes this build writes for that message:
    /// whitespace, another member order, an escape `rbw-json` would not write, an address in another
    /// spelling. One message has one encoding.
    NotCanonical,
}

impl DecodeError {
    /// A [`DecodeError::Field`].
    pub(crate) fn field(field: &'static str, problem: Problem) -> Self {
        Self::Field { field, problem }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { len, max } => {
                write!(f, "control frame of {len} bytes is over the limit of {max}")
            }
            Self::Truncated { have } => {
                write!(f, "control channel ended {have} bytes into a frame")
            }
            Self::TrailingBytes => f.write_str("bytes after the control frame"),
            Self::NotJson { offset } => {
                write!(f, "control message is not JSON at byte {offset}")
            }
            Self::NotAnObject => f.write_str("control message is not a JSON object"),
            Self::UnknownType(tag) => write!(f, "unknown control message type {tag:?}"),
            Self::Field { field, problem } => {
                let what = match problem {
                    Problem::Missing => "is missing",
                    Problem::WrongType => "has the wrong JSON type",
                    Problem::BadValue => "has an unreadable value",
                };
                write!(f, "control message field {field:?} {what}")
            }
            Self::UnexpectedField(name) => {
                write!(f, "control message has an unexpected field {name:?}")
            }
            Self::NotCanonical => f.write_str("control message is not in its one encoding"),
        }
    }
}

impl Error for DecodeError {}

/// `payload` with its length prefix.
pub(crate) fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let too_large = EncodeError::TooLarge {
        len: payload.len(),
        max: MAX_FRAME_LEN,
    };
    if payload.len() > MAX_FRAME_LEN {
        return Err(too_large);
    }
    let len = u32::try_from(payload.len()).map_err(|_| too_large)?;
    let mut frame = Vec::with_capacity(payload.len().saturating_add(HEADER_LEN));
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Where the first frame in `buf` ends, if `buf` holds all of it: `Ok(None)` means more bytes are
/// needed. The announced length is checked against `max` as soon as the prefix is there.
fn frame_end(buf: &[u8], max: usize) -> Result<Option<usize>, DecodeError> {
    let Some(prefix) = buf.first_chunk::<HEADER_LEN>() else {
        return Ok(None);
    };
    let announced = u32::from_be_bytes(*prefix);
    let too_large = DecodeError::FrameTooLarge {
        len: u64::from(announced),
        max,
    };
    let len = usize::try_from(announced).map_err(|_| too_large.clone())?;
    if len > max {
        return Err(too_large);
    }
    let end = len.checked_add(HEADER_LEN).ok_or(too_large)?;
    Ok((buf.len() >= end).then_some(end))
}

/// Takes messages out of a byte stream. No I/O: the caller reads the socket and feeds what it got.
///
/// ```text
/// loop {
///     n = read(socket, chunk)            // 0: call end_of_stream() and stop
///     decoder.feed(&chunk[..n])
///     while let Some(message) = decoder.next_message()? { ... }
/// }
/// ```
///
/// Memory: the decoder buffers what it is fed and nothing else. It never reserves from the length
/// prefix, and it refuses a prefix over its limit before the payload arrives. A caller that drains
/// [`Self::next_message`] after every [`Self::feed`] therefore holds at most one unfinished frame plus
/// its own last chunk. The first error is final and comes back from every later call.
pub struct Decoder {
    buf: Vec<u8>,
    max_frame_len: usize,
    failed: Option<DecodeError>,
}

impl fmt::Debug for Decoder {
    /// The buffer can hold a secret on its way through, so only its length is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("buffered", &self.buf.len())
            .field("max_frame_len", &self.max_frame_len)
            .field("failed", &self.failed)
            .finish()
    }
}

impl Decoder {
    /// A decoder that accepts payloads of at most `max_frame_len` bytes, and never more than
    /// [`MAX_FRAME_LEN`]. A child passes [`MAX_FRAME_LEN`]; the launcher passes [`CHILD_FRAME_LIMIT`].
    pub fn new(max_frame_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_frame_len: max_frame_len.min(MAX_FRAME_LEN),
            failed: None,
        }
    }

    /// Appends bytes read from the peer. After an error they are dropped.
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.failed.is_none() {
            self.buf.extend_from_slice(bytes);
        }
    }

    /// The next message, or `None` when the buffer holds no complete frame.
    pub fn next_message(&mut self) -> Result<Option<Message>, DecodeError> {
        self.next_with(Message::from_payload)
    }

    /// [`Decoder::next_message`] for a channel with messages of its own: `read` makes one of a payload.
    pub(crate) fn next_with<M>(
        &mut self,
        read: impl FnOnce(&[u8]) -> Result<M, DecodeError>,
    ) -> Result<Option<M>, DecodeError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = match frame_end(&self.buf, self.max_frame_len) {
            Ok(None) => return Ok(None),
            Ok(Some(end)) => {
                let payload = self.buf.get(HEADER_LEN..end).unwrap_or_default();
                let result = read(payload);
                self.buf.drain(..end.min(self.buf.len()));
                result
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(message) => Ok(Some(message)),
            Err(error) => {
                self.buf = Vec::new();
                self.failed = Some(error.clone());
                Err(error)
            }
        }
    }

    /// To be called when the peer closed the stream: an error if it closed inside a frame.
    pub fn end_of_stream(&self) -> Result<(), DecodeError> {
        match &self.failed {
            Some(error) => Err(error.clone()),
            None if self.buf.is_empty() => Ok(()),
            None => Err(DecodeError::Truncated {
                have: self.buf.len(),
            }),
        }
    }

    /// How many bytes are waiting for the rest of their frame.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

/// [`Message::decode`]: `frame` is exactly one frame.
pub(crate) fn decode_one(frame: &[u8]) -> Result<Message, DecodeError> {
    match frame_end(frame, MAX_FRAME_LEN)? {
        None => Err(DecodeError::Truncated { have: frame.len() }),
        Some(end) if end != frame.len() => Err(DecodeError::TrailingBytes),
        Some(end) => Message::from_payload(frame.get(HEADER_LEN..end).unwrap_or_default()),
    }
}
