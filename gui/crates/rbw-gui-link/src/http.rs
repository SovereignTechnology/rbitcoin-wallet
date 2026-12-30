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

/// A connection to a server on this machine.
pub fn connect(address: SocketAddr, until: Deadline) -> io::Result<TcpStream> {
    let wait = until.left()?.map_or(CONNECT, |left| left.min(CONNECT));
    TcpStream::connect_timeout(&address, wait)
}

/// Sends the request and reads the reply, with a body of at most `limit` bytes.
pub fn exchange(
    stream: &mut TcpStream,
    request: &[u8],
    limit: u64,
    until: Deadline,
) -> Result<ReceivedReply, Trouble> {
    let mut rest = request;
    while !rest.is_empty() {
        // A time limit of the system's is one of each write, and a slow reader takes many.
        stream.set_write_timeout(until.left()?)?;
        let written = match stream.write(rest) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero).into()),
            written => written?,
        };
        rest = rest.get(written..).unwrap_or_default();
    }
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

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn a_reader_that_is_slow_does_not_hold_a_request_for_longer_than_its_time() {
        const LENGTH: usize = 64 << 20;
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("its address");
        let reader = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            let mut buffer = vec![0; 1 << 16];
            let mut length = 0;
            for turn in 0.. {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => length += read,
                }
                if turn < 100 {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            length
        });
        let until = Deadline::after(Some(Duration::from_millis(300)));
        let mut stream = connect(address, until).expect("a connection");
        let result = exchange(&mut stream, &vec![b'x'; LENGTH], 1, until);
        assert!(matches!(result, Err(Trouble::TimedOut)), "{result:?}");
        drop(stream);
        assert!(reader.join().expect("the reader") < LENGTH);
    }
}
