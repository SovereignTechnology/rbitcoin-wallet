//! The bytes. The crate documentation has the layout.

use std::fmt;
use std::io::{self, Read};

use crate::request::{DESCRIPTOR_MAX, FINGERPRINT_LEN, Fingerprint, Reply, Request};

/// The longest payload of a request. A request of the RPC has at most 32 MiB, which is 24 MiB of a PSBT; the wallet puts
/// the transactions that are spent into it.
pub const MAX_REQUEST_LEN: usize = 64 * 1024 * 1024;

/// The longest payload of a reply: a line with the longest PSBT in it, which is a third longer in its text, and as much
/// again.
pub const MAX_REPLY_LEN: usize = 192 * 1024 * 1024;

/// The bytes of a length prefix.
const HEADER_LEN: usize = 4;

/// How much is read at once.
const CHUNK: usize = 64 * 1024;

/// Why a frame was not read or not written.
#[derive(Debug)]
pub enum LinkError {
    /// The payload is longer than the limit.
    TooLong,
    /// The peer closed the link inside a frame.
    Truncated,
    /// The payload is no request, or no reply.
    Malformed,
    /// The socket failed.
    Io(io::Error),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("a frame is longer than the limit"),
            Self::Truncated => f.write_str("the link ended inside a frame"),
            Self::Malformed => f.write_str("a frame is malformed"),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for LinkError {}

/// What is left of a payload.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)?.try_into().ok().map(u32::from_be_bytes)
    }

    fn fingerprint(&mut self) -> Option<Fingerprint> {
        Fingerprint::new(self.take(FINGERPRINT_LEN)?)
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    fn end<T>(self, value: T) -> Option<T> {
        self.0.is_empty().then_some(value)
    }
}

/// A descriptor is made of printable ASCII (`core:src/script/descriptor.cpp:139-142`). What is not one is in no
/// argument.
fn descriptor(bytes: &[u8]) -> Option<String> {
    let printable = bytes.iter().all(|byte| (b' '..=b'~').contains(byte));
    let text = std::str::from_utf8(bytes).ok()?;
    (printable && !text.is_empty() && text.len() <= DESCRIPTOR_MAX).then(|| text.to_owned())
}

fn read_request(payload: &[u8]) -> Option<Request> {
    let mut fields = Fields(payload);
    let request = match fields.u8()? {
        1 => Request::Enumerate,
        2 => Request::DisplayAddress {
            fingerprint: fields.fingerprint()?,
            descriptor: descriptor(fields.rest())?,
        },
        3 => Request::GetDescriptors {
            fingerprint: fields.fingerprint()?,
            account: fields.u32()?,
        },
        4 => Request::SignTransaction {
            fingerprint: fields.fingerprint()?,
            psbt: fields.rest().to_vec(),
        },
        _ => return None,
    };
    fields.end(request)
}

pub(crate) fn read_reply(payload: &[u8]) -> Option<Reply> {
    let mut fields = Fields(payload);
    Some(match fields.u8()? {
        1 => Reply::Line(fields.rest().to_vec()),
        2 => {
            let len = usize::try_from(fields.u32()?).ok()?;
            Reply::Enumerated {
                command: fields.take(len)?.to_vec(),
                line: fields.rest().to_vec(),
            }
        }
        3 => Reply::Failed(fields.rest().to_vec()),
        _ => return None,
    })
}

/// A frame of these parts.
fn frame(parts: &[&[u8]], max: usize) -> Result<Vec<u8>, LinkError> {
    let len = parts
        .iter()
        .fold(0_usize, |sum, part| sum.saturating_add(part.len()));
    if len > max {
        return Err(LinkError::TooLong);
    }
    let prefix = u32::try_from(len).map_err(|_| LinkError::TooLong)?;
    let mut out = Vec::with_capacity(len.saturating_add(HEADER_LEN));
    out.extend_from_slice(&prefix.to_be_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// The frame of a request.
pub fn request_frame(request: &Request) -> Result<Vec<u8>, LinkError> {
    let max = MAX_REQUEST_LEN;
    match request {
        Request::Enumerate => frame(&[&[1]], max),
        Request::DisplayAddress {
            fingerprint,
            descriptor: text,
        } => {
            if descriptor(text.as_bytes()).is_none() {
                return Err(LinkError::Malformed);
            }
            frame(&[&[2], fingerprint.as_bytes(), text.as_bytes()], max)
        }
        Request::GetDescriptors {
            fingerprint,
            account,
        } => frame(&[&[3], fingerprint.as_bytes(), &account.to_be_bytes()], max),
        Request::SignTransaction { fingerprint, psbt } => {
            frame(&[&[4], fingerprint.as_bytes(), psbt], max)
        }
    }
}

/// The frame of a reply.
pub fn reply_frame(reply: &Reply) -> Result<Vec<u8>, LinkError> {
    let max = MAX_REPLY_LEN;
    match reply {
        Reply::Line(line) => frame(&[&[1], line], max),
        Reply::Enumerated { command, line } => {
            let len = u32::try_from(command.len()).map_err(|_| LinkError::TooLong)?;
            frame(&[&[2], &len.to_be_bytes(), command, line], max)
        }
        Reply::Failed(text) => frame(&[&[3], text], max),
    }
}

/// What [`RequestReader::read`] found.
#[derive(Debug)]
pub enum Received {
    /// Nothing is there now.
    Nothing,
    /// Some of a request.
    Part,
    /// A request.
    Request(Request),
    /// The asker closed the link, between two frames.
    End,
}

/// The launcher's end, as far as it reads: one request, from a socket that does not block. No byte after the request is
/// read, so that what an asker sends while its call runs stays in the socket.
#[derive(Debug, Default)]
pub struct RequestReader {
    header: Vec<u8>,
    payload: Vec<u8>,
}

impl RequestReader {
    /// A reader before its first byte.
    pub fn new() -> Self {
        Self::default()
    }

    /// The length of the payload, once it is known.
    fn expected(&self) -> Result<Option<usize>, LinkError> {
        let Ok(header) = <[u8; HEADER_LEN]>::try_from(self.header.as_slice()) else {
            return Ok(None);
        };
        let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| LinkError::TooLong)?;
        if len > MAX_REQUEST_LEN {
            return Err(LinkError::TooLong);
        }
        Ok(Some(len))
    }

    /// Reads once from `stream`, what is there and no more than one chunk. After a request the reader is new again.
    pub fn read(&mut self, stream: &mut impl Read) -> Result<Received, LinkError> {
        let expected = self.expected()?;
        let (part, missing) = match expected {
            None => {
                let missing = HEADER_LEN.saturating_sub(self.header.len());
                (&mut self.header, missing)
            }
            Some(len) => {
                let missing = len.saturating_sub(self.payload.len());
                (&mut self.payload, missing)
            }
        };
        let mut chunk = [0; CHUNK];
        let room = chunk.get_mut(..missing.min(CHUNK)).unwrap_or_default();
        if !room.is_empty() {
            match stream.read(room) {
                Ok(0) if expected.is_none() && part.is_empty() => return Ok(Received::End),
                Ok(0) => return Err(LinkError::Truncated),
                Ok(len) => part.extend_from_slice(room.get(..len).unwrap_or_default()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(Received::Nothing);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(LinkError::Io(error)),
            }
        }
        match self.expected()? {
            Some(len) if len == self.payload.len() => {
                let payload = std::mem::take(&mut self.payload);
                self.header.clear();
                read_request(&payload)
                    .map(Received::Request)
                    .ok_or(LinkError::Malformed)
            }
            _ => Ok(Received::Part),
        }
    }
}

/// Reads one payload of at most `max` bytes, from a socket that blocks.
pub(crate) fn read_payload(stream: &mut impl Read, max: usize) -> Result<Vec<u8>, LinkError> {
    let mut header = [0; HEADER_LEN];
    stream.read_exact(&mut header).map_err(LinkError::Io)?;
    let len = u32::from_be_bytes(header);
    let expected = usize::try_from(len).map_err(|_| LinkError::TooLong)?;
    if expected > max {
        return Err(LinkError::TooLong);
    }
    // The buffer grows with the bytes that arrive.
    let mut payload = Vec::new();
    stream
        .by_ref()
        .take(u64::from(len))
        .read_to_end(&mut payload)
        .map_err(LinkError::Io)?;
    if payload.len() != expected {
        return Err(LinkError::Truncated);
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn fingerprint() -> Fingerprint {
        Fingerprint::new(b"00aBcD01").unwrap()
    }

    fn requests() -> Vec<Request> {
        vec![
            Request::Enumerate,
            Request::DisplayAddress {
                fingerprint: fingerprint(),
                descriptor: "raw(deadbeef)#89f8spxm".to_owned(),
            },
            Request::GetDescriptors {
                fingerprint: fingerprint(),
                account: 7,
            },
            Request::SignTransaction {
                fingerprint: fingerprint(),
                psbt: b"psbt\xff\0".to_vec(),
            },
        ]
    }

    /// Everything a reader finds in these bytes, and then the end of the link.
    fn read_all(mut bytes: &[u8]) -> Result<Vec<Request>, LinkError> {
        let mut reader = RequestReader::new();
        let mut found = Vec::new();
        loop {
            match reader.read(&mut bytes)? {
                Received::Request(request) => found.push(request),
                Received::End => return Ok(found),
                Received::Part | Received::Nothing => {}
            }
        }
    }

    #[test]
    fn the_bytes_are_the_documented_ones() {
        let payloads: Vec<Vec<u8>> = requests()
            .iter()
            .map(|request| request_frame(request).unwrap().split_off(4))
            .collect();
        assert_eq!(payloads[0], b"\x01");
        assert_eq!(payloads[1], b"\x0200aBcD01raw(deadbeef)#89f8spxm");
        assert_eq!(payloads[2], b"\x0300aBcD01\0\0\0\x07");
        assert_eq!(payloads[3], b"\x0400aBcD01psbt\xff\0");
        let reply = |reply| reply_frame(&reply).unwrap();
        assert_eq!(reply(Reply::Line(b"[]".to_vec())), b"\0\0\0\x03\x01[]");
        assert_eq!(
            reply(Reply::Enumerated {
                command: b"a b".to_vec(),
                line: b"[]".to_vec()
            }),
            b"\0\0\0\x0a\x02\0\0\0\x03a b[]"
        );
        assert_eq!(reply(Reply::Failed(Vec::new())), b"\0\0\0\x01\x03");
    }

    #[test]
    fn requests_are_read_whole_and_in_pieces() {
        let all = requests();
        let mut bytes = Vec::new();
        for request in &all {
            bytes.extend(request_frame(request).unwrap());
        }
        assert!(read_all(&bytes).unwrap() == all);
        // A stream that gives one byte at a time.
        struct Slow<'a>(&'a [u8]);
        impl Read for Slow<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let len = buf.len().min(1);
                self.0.read(&mut buf[..len])
            }
        }
        let (mut slow, mut reader, mut found) = (Slow(&bytes), RequestReader::new(), Vec::new());
        loop {
            match reader.read(&mut slow).unwrap() {
                Received::Request(request) => found.push(request),
                Received::End => break,
                _ => {}
            }
        }
        assert!(found == all);
        // Cut anywhere but between two frames it is an error, and never a request more.
        let mut ends = vec![0];
        for request in &all {
            ends.push(ends.last().unwrap() + request_frame(request).unwrap().len());
        }
        for cut in 0..bytes.len() {
            let found = read_all(&bytes[..cut]);
            match ends.iter().position(|end| *end == cut) {
                Some(count) => assert!(found.unwrap() == all[..count]),
                None => assert!(matches!(found, Err(LinkError::Truncated)), "{cut}"),
            }
        }
    }

    #[test]
    fn a_reader_takes_no_byte_of_the_next_frame() {
        let mut bytes = request_frame(&Request::Enumerate).unwrap();
        bytes.extend_from_slice(b"next");
        let (mut stream, mut reader) = (bytes.as_slice(), RequestReader::new());
        loop {
            if let Received::Request(request) = reader.read(&mut stream).unwrap() {
                assert!(request == Request::Enumerate);
                break;
            }
        }
        assert_eq!(stream, b"next");
    }

    #[test]
    fn requests_that_are_none() {
        let framed = |payload: &[u8]| {
            let mut bytes = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
            bytes.extend_from_slice(payload);
            bytes
        };
        for payload in [
            b"".as_slice(),
            b"\0",
            b"\x05",
            b"\xff",
            // Something behind it.
            b"\x01\0",
            b"\x0300aBcD01\0\0\0\x07\0",
            // Too short.
            b"\x02",
            b"\x0200aBcD0",
            b"\x0300aBcD01\0\0\0",
            b"\x04",
            b"\x0400aBcD0",
            // No fingerprint: a space, a sign, a letter too far, a byte that is no text, a command.
            b"\x03 0aBcD01\0\0\0\0",
            b"\x03-0aBcD01\0\0\0\0",
            b"\x030gaBcD01\0\0\0\0",
            b"\x03\xff0aBcD01\0\0\0\0",
            b"\x03; rm -rf\0\0\0\0",
            // No descriptor: none, a line feed, a zero byte, what is not ASCII.
            b"\x0200aBcD01",
            b"\x0200aBcD01raw(00)\n",
            b"\x0200aBcD01raw(00)\0x",
            b"\x0200aBcD01raw(\xc3\xa9)",
            b"\x0200aBcD01raw(\xff)",
        ] {
            let found = read_all(&framed(payload));
            assert!(matches!(found, Err(LinkError::Malformed)), "{payload:?}");
        }
        let mut long = b"\x0200aBcD01".to_vec();
        long.extend(std::iter::repeat_n(b'a', DESCRIPTOR_MAX));
        assert_eq!(read_all(&framed(&long)).unwrap().len(), 1);
        long.push(b'a');
        assert!(matches!(
            read_all(&framed(&long)),
            Err(LinkError::Malformed)
        ));
    }

    #[test]
    fn a_length_is_no_promise() {
        // One byte more than is taken, and nothing is asked of the stream after it.
        let len = u32::try_from(MAX_REQUEST_LEN).unwrap();
        let found = read_all(&(len + 1).to_be_bytes());
        assert!(matches!(found, Err(LinkError::TooLong)));
        assert!(matches!(read_all(&[0xff; 64]), Err(LinkError::TooLong)));
        // The longest, of which nothing comes: no memory is taken for it.
        let mut reader = RequestReader::new();
        let mut header = &len.to_be_bytes()[..];
        assert!(matches!(reader.read(&mut header), Ok(Received::Part)));
        assert_eq!(reader.payload.capacity(), 0);
    }

    #[test]
    fn what_does_not_fit_is_not_sent() {
        let psbt = vec![0; MAX_REQUEST_LEN - 8];
        let request = Request::SignTransaction {
            fingerprint: fingerprint(),
            psbt,
        };
        assert!(matches!(request_frame(&request), Err(LinkError::TooLong)));
        for text in ["", "a\nb", "\u{e9}", &"a".repeat(DESCRIPTOR_MAX + 1)] {
            let request = Request::DisplayAddress {
                fingerprint: fingerprint(),
                descriptor: text.to_owned(),
            };
            assert!(matches!(request_frame(&request), Err(LinkError::Malformed)));
        }
        let reply = Reply::Line(vec![0; MAX_REPLY_LEN]);
        assert!(matches!(reply_frame(&reply), Err(LinkError::TooLong)));
    }

    #[test]
    fn replies_that_are_none() {
        for payload in [
            b"".as_slice(),
            b"\0",
            b"\x04",
            b"\x02",
            b"\x02\0\0\0",
            b"\x02\0\0\0\x01",
            b"\x02\xff\xff\xff\xffa",
        ] {
            assert!(read_reply(payload).is_none(), "{payload:?}");
        }
        for reply in [
            Reply::Line(Vec::new()),
            Reply::Line(b"{}\xff".to_vec()),
            Reply::Enumerated {
                command: Vec::new(),
                line: Vec::new(),
            },
            Reply::Enumerated {
                command: b"c".to_vec(),
                line: b"l".to_vec(),
            },
            Reply::Failed(b"no".to_vec()),
        ] {
            let bytes = reply_frame(&reply).unwrap();
            assert!(read_reply(&bytes[4..]) == Some(reply));
        }
    }

    #[test]
    fn nothing_is_shown() {
        for request in requests() {
            let shown = format!("{request:?}");
            assert!(shown.ends_with("(<redacted>)"), "{shown}");
            assert!(!shown.contains("aBcD") && !shown.contains("raw"));
        }
        for reply in [
            Reply::Line(b"secret".to_vec()),
            Reply::Enumerated {
                command: b"secret".to_vec(),
                line: b"secret".to_vec(),
            },
            Reply::Failed(b"secret".to_vec()),
        ] {
            assert!(!format!("{reply:?}").contains("secret"));
        }
        assert_eq!(format!("{:?}", fingerprint()), "Fingerprint(<redacted>)");
    }
}
