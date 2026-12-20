//! Messages that come with a descriptor (`SCM_RIGHTS`, `unix(7)`): the launcher's writes and the child's
//! reader. The crate documentation ("Descriptors") says why a queue is enough.

use std::collections::VecDeque;
use std::io::{self, IoSlice, IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use rustix::cmsg_space;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

use crate::channel::{RecvError, SendError, next_message};
use crate::frame::Decoder;
use crate::message::{Message, Role};

/// How many descriptors may wait for their messages. Two can: the rest of one frame and the whole of the
/// next may come in one read. More than this is not the launcher.
const QUEUE_MAX: usize = 4;

/// Writes [`Message::WorkerLink`] for `peer` with `link`, the child's end of the pair, as its descriptor.
/// Blocks until the whole frame is in the socket; the caller's copy of `link` is closed when this
/// returns, so that the end of the pair is the child's and nobody else's.
pub fn write_worker_link(
    stream: &UnixStream,
    peer: Role,
    link: UnixStream,
) -> Result<(), SendError> {
    write_with(stream, &Message::WorkerLink { peer }, link.as_fd())
}

/// Writes [`Message::FileHandle`] for the call `id` with `file`, which the launcher opened for it, as its descriptor
/// (`spec/06-security.md` SE-053). As [`write_worker_link`]: the caller's copy of `file` is closed when this returns.
pub fn write_file_handle(stream: &UnixStream, id: u64, file: OwnedFd) -> Result<(), SendError> {
    write_with(stream, &Message::FileHandle { id }, file.as_fd())
}

/// Writes [`Message::Listener`] for `addr` with `listener`, a socket the launcher bound to `addr` and listens on, as its
/// descriptor (`spec/01-transport.md` TR-001). Unlike the two above, the caller keeps its copy: the edge gets one of
/// the same socket, and the launcher holds its own for the run, never to accept on it.
pub fn write_listener(
    stream: &UnixStream,
    addr: SocketAddr,
    listener: BorrowedFd<'_>,
) -> Result<(), SendError> {
    write_with(stream, &Message::Listener { addr }, listener)
}

/// Writes `message` with `descriptor` attached to its first bytes.
fn write_with(
    mut stream: &UnixStream,
    message: &Message,
    descriptor: BorrowedFd<'_>,
) -> Result<(), SendError> {
    let frame = message.encode().map_err(SendError::Encode)?;
    let descriptors = [descriptor];
    let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        // The space is for exactly this.
        return Err(SendError::Io(io::Error::other("no room for a descriptor")));
    }
    let sent = loop {
        let sent = sendmsg(
            stream,
            &[IoSlice::new(&frame)],
            &mut control,
            SendFlags::NOSIGNAL,
        );
        match sent.map_err(io::Error::from) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            sent => break sent.map_err(SendError::Io)?,
        }
    };
    // The descriptor went with the first bytes; what the socket did not take follows without it.
    stream
        .write_all(frame.get(sent..).unwrap_or_default())
        .map_err(SendError::Io)
}

/// Reads messages and the descriptors that come with some of them: a child's end of its control channel.
/// Like [`MessageReader`](crate::MessageReader) it owns the receive state, so one channel has one reader.
#[derive(Debug)]
pub struct LinkReader {
    stream: UnixStream,
    decoder: Decoder,
    /// Descriptors that came and whose messages are not read yet, in their order.
    waiting: VecDeque<OwnedFd>,
    /// A message and a descriptor did not match: nothing is read any more.
    mismatched: bool,
}

impl LinkReader {
    /// A reader that accepts payloads of at most `max_frame_len` bytes:
    /// [`MAX_FRAME_LEN`](crate::MAX_FRAME_LEN) in a child.
    pub fn new(stream: UnixStream, max_frame_len: usize) -> Self {
        Self {
            stream,
            decoder: Decoder::new(max_frame_len),
            waiting: VecDeque::new(),
            mismatched: false,
        }
    }

    /// Reads one message, with the descriptor it came with if it is a [`Message::WorkerLink`] (a socket), a
    /// [`Message::FileHandle`] (a file) or a [`Message::Listener`] (a listening socket), and with none if it is
    /// another. The rules of
    /// [`MessageReader::read_message`](crate::MessageReader::read_message) hold for `timeout`.
    pub fn read_message(
        &mut self,
        timeout: Option<Duration>,
    ) -> Result<(Message, Option<OwnedFd>), RecvError> {
        if self.mismatched {
            return Err(RecvError::Descriptor);
        }
        let result = self.next(timeout);
        if let Err(error) = &result
            && !matches!(error, RecvError::TimedOut)
        {
            // The channel is dead: no descriptor is kept.
            self.waiting.clear();
            self.mismatched = matches!(error, RecvError::Descriptor);
        }
        result
    }

    fn next(&mut self, timeout: Option<Duration>) -> Result<(Message, Option<OwnedFd>), RecvError> {
        let waiting = &mut self.waiting;
        let message = next_message(&self.stream, &mut self.decoder, timeout, |stream, chunk| {
            receive(stream, chunk, waiting)
        })?;
        let descriptor = match message {
            Message::WorkerLink { .. } | Message::FileHandle { .. } | Message::Listener { .. } => {
                Some(self.waiting.pop_front().ok_or(RecvError::Descriptor)?)
            }
            _ => None,
        };
        // With nothing buffered, what still waits came with a message that has no descriptor.
        if self.decoder.buffered() == 0 && !self.waiting.is_empty() {
            return Err(RecvError::Descriptor);
        }
        Ok((message, descriptor))
    }
}

/// One `recvmsg`. A descriptor that came goes to the end of `waiting`, closed on `exec` as every
/// descriptor of this workspace is.
fn receive(
    stream: &UnixStream,
    chunk: &mut [u8],
    waiting: &mut VecDeque<OwnedFd>,
) -> Result<usize, RecvError> {
    let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = recvmsg(
        stream,
        &mut [IoSliceMut::new(chunk)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|errno| RecvError::Io(io::Error::from(errno)))?;
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(descriptors) = message {
            waiting.extend(descriptors);
        }
    }
    // More descriptors than the launcher attaches to one message: the kernel closed the rest.
    if received.flags.contains(ReturnFlags::CTRUNC) || waiting.len() > QUEUE_MAX {
        return Err(RecvError::Descriptor);
    }
    Ok(received.bytes)
}
