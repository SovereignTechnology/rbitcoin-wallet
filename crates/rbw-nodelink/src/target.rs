//! Where the node's RPC is, the credentials for it, and a connection to it.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rbw_coreutil::{encode_base64, trim_bytes};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};

/// The most bytes read of a credential file, which holds one short line.
const CREDENTIAL_FILE_MAX: u64 = 4096;

/// What a TCP connection presents to the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// The node's own token, from its `rpc.token` file, as `Authorization: Bearer <token>`. The file's
    /// text is used without the whitespace around it, as the node uses it
    /// (`rbitcoin:crates/rbitcoin-rpc/src/auth.rs:186-214`), and only if every byte is printable ASCII, so
    /// that nothing in it can leave the header line.
    TokenFile(PathBuf),
    /// A Core-format cookie file, `username:password`, as `Authorization: Basic`. The node takes one on
    /// TCP when it was started with a cookie file (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1702-1716`)
    /// and refuses a file that ends with a line ending or lacks either half
    /// (`rbitcoin:crates/rbitcoin-rpc/src/auth.rs:144-158`); this link holds the file to the same rule and
    /// sends its bytes as they are.
    CookieFile(PathBuf),
}

/// Where the node's RPC is (`spec/04` CS-082).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// The node's unix socket. The node asks for no credential there and none is sent (`spec/06` SE-040).
    Unix(PathBuf),
    /// TCP.
    Tcp {
        /// The node's RPC address.
        addr: SocketAddr,
        /// What to present there. The file is read by this process when a request needs it, and again
        /// after the node answers 401 (`spec/06` SE-041).
        credential: Credential,
    },
}

/// The `Authorization` value for a token file's content.
fn bearer_of(content: &[u8]) -> Option<Vec<u8>> {
    let token = trim_bytes(content);
    let printable = token.iter().all(|c| (0x21..=0x7e).contains(c));
    (!token.is_empty() && printable).then(|| [b"Bearer ", token].concat())
}

/// The `Authorization` value for a cookie file's content.
fn basic_of(content: &[u8]) -> Option<Vec<u8>> {
    let colon = content.iter().position(|&c| c == b':')?;
    let both_halves = colon > 0 && colon.checked_add(1)? < content.len();
    let one_line = !content.iter().any(|&c| c == b'\n' || c == b'\r');
    let text = std::str::from_utf8(content).is_ok();
    (both_halves && one_line && text)
        .then(|| [b"Basic ", encode_base64(content).as_bytes()].concat())
}

/// At most [`CREDENTIAL_FILE_MAX`] bytes of a file; `None` for a longer one or one that cannot be read.
fn read_credential_file(path: &Path) -> Option<Vec<u8>> {
    let mut content = Vec::new();
    File::open(path)
        .ok()?
        .take(CREDENTIAL_FILE_MAX.saturating_add(1))
        .read_to_end(&mut content)
        .ok()?;
    let len = u64::try_from(content.len()).ok()?;
    (len <= CREDENTIAL_FILE_MAX).then_some(content)
}

impl Credential {
    /// Reads the file and makes the value of the `Authorization` header. `None` when the file cannot be
    /// read or holds nothing that may be sent.
    pub(crate) fn authorization(&self) -> Option<Vec<u8>> {
        match self {
            Self::TokenFile(path) => bearer_of(&read_credential_file(path)?),
            Self::CookieFile(path) => basic_of(&read_credential_file(path)?),
        }
    }
}

/// A connection to the node.
pub(crate) enum Stream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

/// Connects to a unix socket, giving up after `timeout`. The standard library has no such call: its
/// connect blocks without limit while the listener's queue is full. The time limit is the socket's send
/// timeout, which Linux applies to a blocking connect; it ends with `EAGAIN` (`unix(7)`, `socket(7)`
/// `SO_SNDTIMEO`).
fn connect_unix(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    set_socket_timeout(&socket, Timeout::Send, Some(timeout))?;
    connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(UnixStream::from(socket))
}

impl Stream {
    /// Connects, giving up after `timeout`, which must not be zero.
    pub(crate) fn connect(target: &Target, timeout: Duration) -> io::Result<Self> {
        match target {
            Target::Unix(path) => connect_unix(path, timeout).map(Self::Unix),
            Target::Tcp { addr, .. } => {
                let stream = TcpStream::connect_timeout(addr, timeout)?;
                stream.set_nodelay(true)?;
                Ok(Self::Tcp(stream))
            }
        }
    }

    /// How long one read may wait; not zero, which the standard library refuses.
    pub(crate) fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.set_read_timeout(Some(timeout)),
            Self::Tcp(stream) => stream.set_read_timeout(Some(timeout)),
        }
    }

    /// How long one write may wait; not zero.
    pub(crate) fn set_write_timeout(&self, timeout: Duration) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.set_write_timeout(Some(timeout)),
            Self::Tcp(stream) => stream.set_write_timeout(Some(timeout)),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(buf),
            Self::Tcp(stream) => stream.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.write(buf),
            Self::Tcp(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.flush(),
            Self::Tcp(stream) => stream.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{basic_of, bearer_of, connect_unix};
    use std::io::ErrorKind;
    use std::time::{Duration, Instant};

    use rbw_testkit::TempDir;
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, listen, socket_with,
    };

    #[test]
    fn a_token_is_trimmed_and_must_fit_a_header_line() {
        assert_eq!(bearer_of(b" abc123\n"), Some(b"Bearer abc123".to_vec()));
        for bad in [
            &b""[..],
            b" \n",
            b"a b",
            b"a\r\nX: y",
            b"caf\xc3\xa9",
            b"a\0",
        ] {
            assert_eq!(bearer_of(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_cookie_is_sent_as_it_is_and_must_have_the_nodes_form() {
        // RFC 7617's own example.
        assert_eq!(
            basic_of(b"Aladdin:open sesame"),
            Some(b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==".to_vec())
        );
        assert_eq!(basic_of(b"u:p:q"), Some(b"Basic dTpwOnE=".to_vec()));
        for bad in [
            &b""[..],
            b":",
            b"user:",
            b":password",
            b"userpassword",
            b"user:password\n",
            b"user:password\r",
            b"us\ner:password",
            b"user:\xff",
        ] {
            assert_eq!(basic_of(bad), None, "{bad:?}");
        }
    }

    /// A listener that never accepts and whose queue is full makes a connect wait; it must not wait for
    /// longer than it was given.
    #[test]
    fn a_connect_to_a_full_unix_listener_ends_in_time() {
        let dir = TempDir::short().unwrap();
        let path = dir.join("s");
        let listener = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        bind(&listener, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        // The shortest queue there is: the standard library asks for the system's longest.
        listen(&listener, 1).unwrap();
        let mut held = Vec::new();
        let started = Instant::now();
        let error = loop {
            match connect_unix(&path, Duration::from_millis(50)) {
                Ok(stream) => held.push(stream),
                Err(error) => break error,
            }
            assert!(held.len() < 100, "the queue never filled");
        };
        assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error}");
        assert!(started.elapsed() < Duration::from_secs(60));
    }
}
