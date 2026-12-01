//! The asker's end.

use std::fmt;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, PoisonError};

use crate::frame::{LinkError, MAX_REPLY_LEN, read_payload, read_reply, request_frame};
use crate::request::{Reply, Request};

/// Why there is no reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskError {
    /// The request does not fit in a frame, or is none. Nothing was sent.
    NotSent,
    /// The launcher is gone, or sent what is no reply to this request.
    Gone,
}

impl fmt::Display for AskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotSent => "The request to the external signer is too large",
            Self::Gone => "The external signer cannot be reached",
        })
    }
}

impl std::error::Error for AskError {}

/// Who has a signer called.
pub trait Signer: Send + Sync {
    /// Has it called, and waits for as long as it takes. Core has no time limit.
    fn ask(&self, request: &Request) -> Result<Reply, AskError>;
}

impl<F: Fn(&Request) -> Result<Reply, AskError> + Send + Sync> Signer for F {
    fn ask(&self, request: &Request) -> Result<Reply, AskError> {
        self(request)
    }
}

impl fmt::Debug for dyn Signer + '_ {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signer")
    }
}

/// Asks the launcher. Any thread asks; a thread that asks while another waits for its reply waits for that one first.
#[derive(Debug)]
pub struct SignerClient {
    /// `None` once the link is gone, or is in the middle of a frame.
    stream: Mutex<Option<UnixStream>>,
}

impl SignerClient {
    /// Takes the link.
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream: Mutex::new(Some(stream)),
        }
    }
}

fn exchange(stream: &mut UnixStream, frame: &[u8], request: &Request) -> Result<Reply, LinkError> {
    stream.write_all(frame).map_err(LinkError::Io)?;
    let payload = read_payload(stream, MAX_REPLY_LEN)?;
    let reply = read_reply(&payload).ok_or(LinkError::Malformed)?;
    match (&reply, request) {
        (Reply::Line(_), Request::Enumerate) => Err(LinkError::Malformed),
        (Reply::Enumerated { .. }, Request::Enumerate) | (Reply::Line(_) | Reply::Failed(_), _) => {
            Ok(reply)
        }
        (Reply::Enumerated { .. }, _) => Err(LinkError::Malformed),
    }
}

impl Signer for SignerClient {
    fn ask(&self, request: &Request) -> Result<Reply, AskError> {
        let frame = request_frame(request).map_err(|_| AskError::NotSent)?;
        let mut slot = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        // Taken out: after a failure, or a panic, nobody goes on in the middle of a frame.
        let mut stream = slot.take().ok_or(AskError::Gone)?;
        let reply = exchange(&mut stream, &frame, request).map_err(|_| AskError::Gone)?;
        *slot = Some(stream);
        Ok(reply)
    }
}
