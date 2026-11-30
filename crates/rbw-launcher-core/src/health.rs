//! The node's health listener, as far as the launcher asks it (`spec/07-launcher.md` LA-064, LA-067,
//! LA-069): where it is, whether the node is alive, and what it says of its progress while it stops.
//!
//! The node binds the listener first, before it takes its datadir lock or opens its store, publishes the
//! bound address in `<datadir>/run/health.addr` and answers in every phase
//! (`rbitcoin:crates/rbitcoin-node/src/run.rs:554-575`, `:2722-2736`). Liveness is `/healthz` and nothing
//! else: `/readyz` says whether the node follows the tip, which is not the launcher's to judge. A small
//! blocking client with a deadline does it: one request per connection, the reply read by
//! `rbw_http::ReplyParser`.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use rbw_http::{ReceivedReply, ReplyParser, ReplyProgress};

/// How long one request may take, connecting included.
pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(2);

/// The largest body the launcher takes from the health listener.
const MAX_BODY: u64 = 4096;

/// What tells one `run/health.addr` from the one a later start of the node writes: the node writes the
/// file anew and renames it into place (`rbitcoin:crates/rbitcoin-node/src/run.rs:2733-2742`), so the
/// file of a new start is another inode. The node does not remove the file when it stops, so the one of
/// the last run is there when the next begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId {
    dev: u64,
    ino: u64,
    mtime: (i64, i64),
}

/// The identity of the file at `path`, `None` if there is none.
pub fn file_id(path: &Path) -> Option<FileId> {
    let metadata = fs::metadata(path).ok()?;
    Some(FileId {
        dev: metadata.dev(),
        ino: metadata.ino(),
        mtime: (metadata.mtime(), metadata.mtime_nsec()),
    })
}

/// The address in a `run/<name>.addr` file: one line, an IP address and a port that is not 0, as the node
/// reads such a file itself (`rbitcoin:crates/rbitcoin-node/src/run.rs:2716-2719`). The launcher asked
/// for a loopback listener (LA-064), and an address that is not loopback is not taken: the file is the
/// node's word, and the launcher connects nowhere else on it.
pub fn read_listener_addr(path: &Path) -> Option<SocketAddr> {
    let text = fs::read_to_string(path).ok()?;
    let addr: SocketAddr = text.trim().parse().ok()?;
    (addr.port() != 0 && addr.ip().is_loopback()).then_some(addr)
}

/// One `GET` on a connection of its own. `None` for anything but a complete reply within
/// [`HEALTH_TIMEOUT`].
fn get(addr: SocketAddr, target: &str) -> Option<ReceivedReply> {
    let deadline = Instant::now().checked_add(HEALTH_TIMEOUT)?;
    let mut stream = TcpStream::connect_timeout(&addr, HEALTH_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(HEALTH_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(HEALTH_TIMEOUT)).ok()?;
    let request = format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut parser = ReplyParser::new(MAX_BODY, false);
    let mut buf = [0u8; 1024];
    while Instant::now() < deadline {
        let read = stream.read(&mut buf).ok()?;
        if read == 0 {
            return parser.finish().ok();
        }
        if let ReplyProgress::Complete { reply, .. } = parser.feed(buf.get(..read)?).ok()? {
            return Some(reply);
        }
    }
    None
}

/// Whether the node answers `/healthz` with 200: it is alive (LA-067).
pub fn is_alive(addr: SocketAddr) -> bool {
    get(addr, "/healthz").is_some_and(|reply| reply.status == 200)
}

/// The body of the node's `/progress`, a small JSON object, if it answers with 200 (LA-069).
pub fn progress(addr: SocketAddr) -> Option<Vec<u8>> {
    get(addr, "/progress")
        .filter(|reply| reply.status == 200)
        .map(|reply| reply.body)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::{Read, Write};
    use std::net::TcpListener;

    use super::*;

    /// Answers `connections` requests on a loopback port with `reply`, then closes.
    fn serve(
        reply: &'static [u8],
        connections: usize,
    ) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            for _ in 0..connections {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 512];
                while !request.ends_with(b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                assert!(request.starts_with(b"GET /"), "{request:?}");
                stream.write_all(reply).unwrap();
            }
        });
        (addr, thread)
    }

    #[test]
    fn liveness_is_a_200_from_healthz() {
        // rbitcoin:crates/rbitcoin-node/src/health.rs:393-395: 200 `ok\n`.
        let ok = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 3\r\n\r\nok\n";
        let (addr, thread) = serve(ok, 1);
        assert!(is_alive(addr));
        thread.join().unwrap();
        let (addr, thread) = serve(
            b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n",
            1,
        );
        assert!(!is_alive(addr));
        thread.join().unwrap();
        // Not HTTP, and a reply cut short.
        let (addr, thread) = serve(b"hello\r\n", 1);
        assert!(!is_alive(addr));
        thread.join().unwrap();
        let (addr, thread) = serve(b"HTTP/1.1 200 OK\r\ncontent-length: 30\r\n\r\nok\n", 1);
        assert!(!is_alive(addr));
        thread.join().unwrap();
        // Nobody listens there any more.
        assert!(!is_alive(addr));
    }

    #[test]
    fn progress_is_the_body_of_a_200() {
        let reply = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 20\r\n\r\n{\"phase\":\"stopping\"}";
        let (addr, thread) = serve(reply, 1);
        assert_eq!(progress(addr).unwrap(), b"{\"phase\":\"stopping\"}");
        thread.join().unwrap();
        let (addr, thread) = serve(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n", 1);
        assert_eq!(progress(addr), None);
        thread.join().unwrap();
    }
}
