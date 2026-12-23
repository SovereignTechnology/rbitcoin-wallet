//! One request and its reply.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use rbw_http::{RECV_BUFFER_SIZE, ReceivedReply, ReplyError, ReplyParser, ReplyProgress};

/// How long a server on this machine may take to accept a connection.
const CONNECT: Duration = Duration::from_secs(5);

/// Until when something is waited for.
#[derive(Clone, Copy, Debug)]
pub struct Deadline(Option<Instant>);

impl Deadline {
    /// This long from now; `None` is without end.
    pub fn after(wait: Option<Duration>) -> Deadline {
        Deadline(wait.and_then(|wait| Instant::now().checked_add(wait)))
    }

    /// What is left of it.
    fn left(self) -> io::Result<Option<Duration>> {
        let Some(until) = self.0 else {
            return Ok(None);
        };
        match until.checked_duration_since(Instant::now()) {
            Some(left) if !left.is_zero() => Ok(Some(left)),
            _ => Err(ErrorKind::TimedOut.into()),
        }
    }
}

/// Why there is no reply.
#[derive(Debug)]
pub enum Trouble {
    /// It took too long.
    TimedOut,
    /// The connection broke.
    Broken(io::Error),
    /// What came is no reply.
    NoReply(ReplyError),
}

impl From<io::Error> for Trouble {
    fn from(error: io::Error) -> Trouble {
        match error.kind() {
            // What a read says when its time is over depends on the system.
            ErrorKind::TimedOut | ErrorKind::WouldBlock => Trouble::TimedOut,
            _ => Trouble::Broken(error),
        }
    }
}

/// A connection for one request.
pub fn connect(address: SocketAddr, until: Deadline) -> io::Result<TcpStream> {
    let wait = until.left()?.map_or(CONNECT, |left| left.min(CONNECT));
    TcpStream::connect_timeout(&address, wait)
}

/// Sends the request and reads the reply, with a body of at most `limit` bytes.
pub fn exchange(
    mut stream: TcpStream,
    request: &[u8],
    limit: u64,
    until: Deadline,
) -> Result<ReceivedReply, Trouble> {
    stream.set_write_timeout(until.left()?)?;
    stream.write_all(request)?;
    let mut parser = ReplyParser::new(limit, false);
    let mut buffer = vec![0; RECV_BUFFER_SIZE];
    loop {
        stream.set_read_timeout(until.left()?)?;
        let read = match stream.read(&mut buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            read => read?,
        };
        if read == 0 {
            return parser.finish().map_err(Trouble::NoReply);
        }
        // A read gives no more than there was room for.
        let bytes = buffer.get(..read).unwrap_or_default();
        if let ReplyProgress::Complete { reply, .. } =
            parser.feed(bytes).map_err(Trouble::NoReply)?
        {
            return Ok(reply);
        }
    }
}
