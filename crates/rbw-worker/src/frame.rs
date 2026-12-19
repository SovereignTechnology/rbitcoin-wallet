//! The bytes of a call and of a reply. The crate documentation has the layout.

use std::fmt;
use std::io::{self, Read, Write};

/// The longest payload of a call. A request's body is at most 32 MiB (`core:src/httpserver.h:82`) and holds the
/// method and the parameters; its path, which names the wallet, and its `Authorization` header, which names the
/// user, come out of a request line and a header block of 8 KiB each.
pub const MAX_CALL_LEN: usize = 33 * 1024 * 1024;

/// The longest payload of a reply: the edge takes 256 MiB from the node, and takes as much from a process of
/// ours.
pub const MAX_REPLY_LEN: usize = 256 * 1024 * 1024;

/// The bytes of a length prefix.
const HEADER_LEN: usize = 4;

/// One RPC and who asked for it.
#[derive(Clone, PartialEq, Eq)]
pub struct Call {
    /// Core's `strMethod`.
    pub method: Vec<u8>,
    /// Core's `authUser`: the user name of the request's credentials.
    pub user: Vec<u8>,
    /// Core's `peerAddr`, when `-logips` is on (`core:src/rpc/request.cpp:242`).
    pub peer: Option<Vec<u8>>,
    /// The wallet the request's path names, decoded; `None` on `/`.
    pub wallet: Option<Vec<u8>>,
    /// For `backupwallet`, `exportwatchonlywallet` and `restorewallet` with a path: the number under which the launcher
    /// handed the process the file it opened, or why it could not (`spec/06-security.md` SE-053). `None` for every other
    /// call.
    pub file: Option<u64>,
    /// The JSON text of `params`, an array or an object, as the client wrote it; `[]` when it gave none.
    pub params: Vec<u8>,
}

/// Parameters can hold private keys, and a wallet's name or a user's is nobody's business in a log.
impl fmt::Debug for Call {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Call")
            .field("method", &String::from_utf8_lossy(&self.method))
            .field("params", &format_args!("<{} bytes>", self.params.len()))
            .finish_non_exhaustive()
    }
}

/// What a call came to: Core's `result`, or the error it threw.
#[derive(Clone, PartialEq, Eq)]
pub enum Reply {
    /// The JSON text of the result.
    Result(Vec<u8>),
    /// The error.
    Error {
        /// Core's `RPCErrorCode`.
        code: i32,
        /// The message, bytes as Core's string is.
        message: Vec<u8>,
    },
}

/// A result or a message can hold an address, a descriptor or a key.
impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Result(json) => write!(f, "Result(<{} bytes>)", json.len()),
            Self::Error { code, message } => {
                write!(f, "Error({code}, <{} bytes>)", message.len())
            }
        }
    }
}

/// Why a frame was not read or not written.
#[derive(Debug)]
pub enum FrameError {
    /// The payload is longer than the limit.
    TooLong,
    /// The peer closed the connection inside a frame.
    Truncated,
    /// The payload is not a call, or not a reply.
    Malformed,
    /// The socket failed.
    Io(io::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("a frame is longer than the limit"),
            Self::Truncated => f.write_str("the connection ended inside a frame"),
            Self::Malformed => f.write_str("a frame is malformed"),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for FrameError {}

/// What is left of a payload.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn bytes(&mut self) -> Option<Vec<u8>> {
        let len = u32::from_be_bytes(self.array()?);
        Some(self.take(usize::try_from(len).ok()?)?.to_vec())
    }

    fn option(&mut self) -> Option<Option<Vec<u8>>> {
        match self.array()? {
            [0] => Some(None),
            [1] => Some(Some(self.bytes()?)),
            _ => None,
        }
    }

    fn rest(self) -> Vec<u8> {
        self.0.to_vec()
    }
}

/// Appends `bytes` with its length.
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), FrameError> {
    let len = u32::try_from(bytes.len()).map_err(|_| FrameError::TooLong)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_option(out: &mut Vec<u8>, bytes: Option<&[u8]>) -> Result<(), FrameError> {
    match bytes {
        None => out.push(0),
        Some(bytes) => {
            out.push(1);
            put_bytes(out, bytes)?;
        }
    }
    Ok(())
}

/// Puts the length in front of a frame that was begun with room for it.
fn finish(mut frame: Vec<u8>, max: usize) -> Result<Vec<u8>, FrameError> {
    let len = frame.len().saturating_sub(HEADER_LEN);
    if len > max {
        return Err(FrameError::TooLong);
    }
    let prefix = u32::try_from(len).map_err(|_| FrameError::TooLong)?;
    if let Some(head) = frame.first_chunk_mut::<HEADER_LEN>() {
        *head = prefix.to_be_bytes();
    }
    Ok(frame)
}

/// The frame of a call.
pub(crate) fn call_frame(id: u64, call: &Call) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::with_capacity(call.params.len().saturating_add(256));
    out.extend_from_slice(&[0; HEADER_LEN]);
    out.extend_from_slice(&id.to_be_bytes());
    put_bytes(&mut out, &call.method)?;
    put_bytes(&mut out, &call.user)?;
    put_option(&mut out, call.peer.as_deref())?;
    put_option(&mut out, call.wallet.as_deref())?;
    match call.file {
        None => out.push(0),
        Some(file) => {
            out.push(1);
            out.extend_from_slice(&file.to_be_bytes());
        }
    }
    out.extend_from_slice(&call.params);
    finish(out, MAX_CALL_LEN)
}

/// What the edge sends.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Incoming {
    /// A call, and its id.
    Call(u64, Call),
    /// The calls in progress are to end.
    Interrupt,
}

/// The id no call has: alone in a payload it says [`Incoming::Interrupt`].
pub(crate) const INTERRUPT_ID: u64 = 0;

/// The frame of [`Incoming::Interrupt`].
pub(crate) fn interrupt_frame() -> Result<Vec<u8>, FrameError> {
    let mut out = vec![0; HEADER_LEN];
    out.extend_from_slice(&INTERRUPT_ID.to_be_bytes());
    finish(out, MAX_CALL_LEN)
}

/// What is in a payload of the edge.
pub(crate) fn read_incoming(payload: &[u8]) -> Result<Incoming, FrameError> {
    if payload == INTERRUPT_ID.to_be_bytes() {
        return Ok(Incoming::Interrupt);
    }
    read_call(payload).map(|(id, call)| Incoming::Call(id, call))
}

/// The call in a payload.
pub(crate) fn read_call(payload: &[u8]) -> Result<(u64, Call), FrameError> {
    let mut fields = Fields(payload);
    let mut read = || {
        let id = u64::from_be_bytes(fields.array()?);
        let method = fields.bytes()?;
        let user = fields.bytes()?;
        let peer = fields.option()?;
        let wallet = fields.option()?;
        let file = match fields.array()? {
            [0] => None,
            [1] => Some(u64::from_be_bytes(fields.array()?)),
            _ => return None,
        };
        Some((id, method, user, peer, wallet, file))
    };
    let (id, method, user, peer, wallet, file) = read().ok_or(FrameError::Malformed)?;
    if id == INTERRUPT_ID {
        return Err(FrameError::Malformed);
    }
    let call = Call {
        method,
        user,
        peer,
        wallet,
        file,
        params: fields.rest(),
    };
    Ok((id, call))
}

/// The frame of a reply.
pub(crate) fn reply_frame(id: u64, reply: &Reply) -> Result<Vec<u8>, FrameError> {
    let len = match reply {
        Reply::Result(json) => json.len(),
        Reply::Error { message, .. } => message.len(),
    };
    let mut out = Vec::with_capacity(len.saturating_add(32));
    out.extend_from_slice(&[0; HEADER_LEN]);
    out.extend_from_slice(&id.to_be_bytes());
    match reply {
        Reply::Result(json) => {
            out.push(0);
            out.extend_from_slice(json);
        }
        Reply::Error { code, message } => {
            out.push(1);
            out.extend_from_slice(&code.to_be_bytes());
            out.extend_from_slice(message);
        }
    }
    finish(out, MAX_REPLY_LEN)
}

/// The reply in a payload.
pub(crate) fn read_reply(payload: &[u8]) -> Result<(u64, Reply), FrameError> {
    let mut fields = Fields(payload);
    let mut read = || {
        let id = u64::from_be_bytes(fields.array()?);
        let code = match fields.array()? {
            [0] => None,
            [1] => Some(i32::from_be_bytes(fields.array()?)),
            _ => return None,
        };
        Some((id, code))
    };
    let (id, code) = read().ok_or(FrameError::Malformed)?;
    let reply = match code {
        None => Reply::Result(fields.rest()),
        Some(code) => Reply::Error {
            code,
            message: fields.rest(),
        },
    };
    Ok((id, reply))
}

/// Reads one payload of at most `max` bytes; `None` when the peer closed the connection between two frames.
/// The buffer grows with the bytes that arrive.
pub(crate) fn read_payload(
    stream: &mut impl Read,
    max: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    stream
        .by_ref()
        .take(HEADER_LEN as u64)
        .read_to_end(&mut header)
        .map_err(FrameError::Io)?;
    if header.is_empty() {
        return Ok(None);
    }
    let header: [u8; HEADER_LEN] = header.try_into().map_err(|_| FrameError::Truncated)?;
    let len = u32::from_be_bytes(header);
    let expected = usize::try_from(len).map_err(|_| FrameError::TooLong)?;
    if expected > max {
        return Err(FrameError::TooLong);
    }
    let mut payload = Vec::new();
    stream
        .by_ref()
        .take(u64::from(len))
        .read_to_end(&mut payload)
        .map_err(FrameError::Io)?;
    if payload.len() != expected {
        return Err(FrameError::Truncated);
    }
    Ok(Some(payload))
}

/// Writes one frame, whole.
pub(crate) fn write_frame(stream: &mut impl Write, frame: &[u8]) -> Result<(), FrameError> {
    stream.write_all(frame).map_err(FrameError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call() -> Call {
        Call {
            method: b"validateaddress".to_vec(),
            user: b"us\xffer".to_vec(),
            peer: Some(b"127.0.0.1:5".to_vec()),
            wallet: Some(Vec::new()),
            file: Some(0x0a0b),
            params: b"[\"a\"]".to_vec(),
        }
    }

    /// The payload of a frame whose prefix is right.
    fn payload(frame: &[u8]) -> &[u8] {
        let (head, rest) = frame.split_first_chunk::<4>().unwrap();
        assert_eq!(u32::from_be_bytes(*head) as usize, rest.len());
        rest
    }

    #[test]
    fn the_bytes_are_the_documented_ones() {
        let frame = call_frame(0x0102_0304_0506_0708, &call()).unwrap();
        assert_eq!(
            payload(&frame),
            [
                b"\x01\x02\x03\x04\x05\x06\x07\x08".as_slice(),
                b"\0\0\0\x0fvalidateaddress",
                b"\0\0\0\x05us\xffer",
                b"\x01\0\0\0\x0b127.0.0.1:5",
                b"\x01\0\0\0\0",
                b"\x01\0\0\0\0\0\0\x0a\x0b",
                b"[\"a\"]",
            ]
            .concat()
        );
        let result = reply_frame(2, &Reply::Result(b"true".to_vec())).unwrap();
        assert_eq!(payload(&result), b"\0\0\0\0\0\0\0\x02\0true");
        let error = Reply::Error {
            code: -5,
            message: b"no".to_vec(),
        };
        let error = reply_frame(3, &error).unwrap();
        assert_eq!(payload(&error), b"\0\0\0\0\0\0\0\x03\x01\xff\xff\xff\xfbno");
    }

    #[test]
    fn calls_and_replies_round_trip() {
        let bare = Call {
            method: Vec::new(),
            user: Vec::new(),
            peer: None,
            wallet: None,
            file: None,
            params: Vec::new(),
        };
        // Id 0 is no call's: it is the interrupt.
        for (id, call) in [(1, call()), (u64::MAX, bare)] {
            let frame = call_frame(id, &call).unwrap();
            assert_eq!(read_call(payload(&frame)).unwrap(), (id, call));
        }
        for reply in [
            Reply::Result(Vec::new()),
            Reply::Result(b"null".to_vec()),
            Reply::Error {
                code: i32::MIN,
                message: Vec::new(),
            },
        ] {
            let frame = reply_frame(7, &reply).unwrap();
            assert_eq!(read_reply(payload(&frame)).unwrap(), (7, reply));
        }
    }

    /// Every cut of a call's head is malformed, and only the head has an end: the parameters are the rest.
    #[test]
    fn a_cut_payload_is_malformed() {
        let call = call();
        let frame = call_frame(1, &call).unwrap();
        let payload = payload(&frame);
        let head = payload.len() - call.params.len();
        for len in 0..payload.len() {
            let read = read_call(&payload[..len]);
            assert_eq!(read.is_ok(), len >= head, "{len}");
        }
        let error = Reply::Error {
            code: -1,
            message: Vec::new(),
        };
        let frame = reply_frame(1, &error).unwrap();
        for len in 0..13 {
            assert!(read_reply(&frame[4..4 + len]).is_err(), "{len}");
        }
        assert!(read_reply(&frame[4..]).is_ok());
    }

    #[test]
    fn a_bad_tag_or_length_is_malformed() {
        let mut frame = call_frame(1, &call()).unwrap();
        let peer_tag = 4 + 8 + 4 + 15 + 4 + 5;
        assert_eq!(frame[peer_tag], 1);
        frame[peer_tag] = 2;
        assert!(matches!(read_call(&frame[4..]), Err(FrameError::Malformed)));
        let mut frame = call_frame(1, &call()).unwrap();
        frame[4 + 8..4 + 8 + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(read_call(&frame[4..]), Err(FrameError::Malformed)));
        let mut frame = call_frame(1, &call()).unwrap();
        let file_tag = 4 + 8 + 4 + 15 + 4 + 5 + 1 + 4 + 11 + 1 + 4;
        assert_eq!(frame[file_tag], 1);
        frame[file_tag] = 2;
        assert!(matches!(read_call(&frame[4..]), Err(FrameError::Malformed)));
        assert!(matches!(
            read_reply(b"\0\0\0\0\0\0\0\x01\x02x"),
            Err(FrameError::Malformed)
        ));
    }

    #[test]
    fn a_payload_is_read_whole_or_refused() {
        let frame = reply_frame(1, &Reply::Result(b"1".to_vec())).unwrap();
        let two = [frame.as_slice(), &frame].concat();
        let mut stream = two.as_slice();
        for _ in 0..2 {
            assert_eq!(
                read_payload(&mut stream, 10).unwrap().unwrap(),
                payload(&frame)
            );
        }
        assert!(read_payload(&mut stream, 10).unwrap().is_none());
        for len in 1..frame.len() {
            assert!(
                matches!(
                    read_payload(&mut &frame[..len], 10),
                    Err(FrameError::Truncated)
                ),
                "{len}"
            );
        }
        // Refused at the prefix: the bytes behind it are not asked for.
        assert!(matches!(
            read_payload(&mut frame.as_slice(), 9),
            Err(FrameError::TooLong)
        ));
        assert!(matches!(
            read_payload(&mut b"\xff\xff\xff\xff".as_slice(), MAX_REPLY_LEN),
            Err(FrameError::TooLong)
        ));
    }

    #[test]
    fn a_frame_over_the_limit_is_not_made() {
        let mut big = call();
        big.params = vec![b' '; MAX_CALL_LEN];
        assert!(matches!(call_frame(1, &big), Err(FrameError::TooLong)));
        let head = call_frame(1, &call()).unwrap().len() - 4 - call().params.len();
        big.params.truncate(MAX_CALL_LEN - head);
        assert_eq!(call_frame(1, &big).unwrap().len(), MAX_CALL_LEN + 4);
    }

    #[test]
    fn debug_output_holds_no_parameter_and_no_result() {
        let mut secret = call();
        secret.params = b"[\"sEcReT\"]".to_vec();
        secret.wallet = Some(b"sEcReT".to_vec());
        secret.user = b"sEcReT".to_vec();
        for text in [
            format!("{secret:?}"),
            format!("{:?}", Reply::Result(b"sEcReT".to_vec())),
            format!(
                "{:?}",
                Reply::Error {
                    code: -5,
                    message: b"sEcReT".to_vec()
                }
            ),
        ] {
            assert!(
                !text.contains("sEcReT") && !text.contains("115, 69"),
                "{text}"
            );
        }
    }

    /// The id 0 alone says it; with a call behind it, it is neither.
    #[test]
    fn an_interruption_is_no_call() {
        let frame = interrupt_frame().unwrap();
        assert_eq!(frame, [0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(read_incoming(&frame[4..]).unwrap(), Incoming::Interrupt);
        let frame = call_frame(1, &call()).unwrap();
        assert_eq!(
            read_incoming(&frame[4..]).unwrap(),
            Incoming::Call(1, call())
        );
        let frame = call_frame(INTERRUPT_ID, &call()).unwrap();
        for bad in [&frame[4..], &[0; 7], &[0; 9], &1u64.to_be_bytes()] {
            assert!(matches!(read_incoming(bad), Err(FrameError::Malformed)));
        }
    }
}
