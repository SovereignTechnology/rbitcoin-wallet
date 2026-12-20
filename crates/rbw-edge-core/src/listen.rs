//! The listening sockets the launcher hands over, and Core's words for socket errors.
//!
//! The edge binds nothing: the launcher binds the RPC server's addresses as Core's `InitHTTPServer` does
//! (`core:src/httpserver.cpp:1363-1387`), logs Core's lines for them, and hands the edge each socket with a
//! `listener` message (`spec/01-transport.md` TR-001). [`take_listener`] checks what came; the edge only
//! accepts on it.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::os::fd::OwnedFd;

use rustix::io::Errno;

/// Core's `NetworkErrorString` (`core:src/util/sock.cpp:433`), which on Linux is `SysErrorString`
/// (`core:src/util/syserror.cpp:18-38`): the system's text and the number, `Connection reset by peer
/// (104)`. The standard library prints the same text followed by ` (os error 104)`.
pub(crate) fn network_error_string(error: &io::Error) -> String {
    let Some(code) = error.raw_os_error() else {
        return error.to_string();
    };
    let text = error.to_string();
    let text = text
        .strip_suffix(&format!(" (os error {code})"))
        .unwrap_or(&text);
    format!("{text} ({code})")
}

/// Core's `IOErrorIsPermanent` (`core:src/util/sock.h:26-29`): everything but `EAGAIN`, `EINTR`,
/// `EWOULDBLOCK` and `EINPROGRESS`.
pub(crate) fn io_error_is_permanent(error: &io::Error) -> bool {
    !matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) && error.raw_os_error() != Some(Errno::INPROGRESS.raw_os_error())
}

/// A socket the launcher handed for `addr` (`rbw_ipc::Message::Listener`) as the listener the edge accepts on: it
/// must be a socket bound to `addr`, as `rbw_ipc::EdgeConfig::binds` names it at the same place. It is made
/// non-blocking, as the launcher made it already: the socket thread must never wait in `accept`. The error is the
/// text of an `rbw-edge: ` line.
pub(crate) fn take_listener(socket: OwnedFd, addr: SocketAddr) -> Result<TcpListener, String> {
    let listener = TcpListener::from(socket);
    match listener.local_addr() {
        Ok(bound) if bound == addr => {}
        Ok(bound) => return Err(format!("the listener for {addr} is bound to {bound}")),
        Err(error) => {
            let error = network_error_string(&error);
            return Err(format!("the listener for {addr} is no socket: {error}"));
        }
    }
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("the listener for {addr}: {}", network_error_string(&error)))?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `core:src/util/syserror.cpp:34`.
    #[test]
    fn errors_read_as_core_writes_them() {
        let reset = io::Error::from_raw_os_error(104);
        assert_eq!(
            network_error_string(&reset),
            "Connection reset by peer (104)"
        );
        assert!(io_error_is_permanent(&reset));
        let pipe = io::Error::from_raw_os_error(32);
        assert_eq!(network_error_string(&pipe), "Broken pipe (32)");
        assert_eq!(
            network_error_string(&io::Error::from(Errno::ADDRINUSE)),
            "Address already in use (98)"
        );
    }

    /// `core:src/util/sock.h:26-29`.
    #[test]
    fn four_errors_are_not_permanent() {
        for errno in [
            Errno::AGAIN,
            Errno::INTR,
            Errno::WOULDBLOCK,
            Errno::INPROGRESS,
        ] {
            assert!(!io_error_is_permanent(&io::Error::from(errno)), "{errno:?}");
        }
        for errno in [Errno::PIPE, Errno::CONNRESET, Errno::BADF, Errno::TIMEDOUT] {
            assert!(io_error_is_permanent(&io::Error::from(errno)), "{errno:?}");
        }
        assert!(io_error_is_permanent(&io::Error::other("no number")));
    }

    /// What the launcher hands is taken when it is a socket bound to the address its message names, and refused
    /// otherwise.
    #[test]
    fn a_handed_listener_must_be_bound_to_its_address() {
        let ours = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ours.local_addr().unwrap();
        let theirs = take_listener(OwnedFd::from(ours.try_clone().unwrap()), addr).unwrap();
        assert_eq!(theirs.local_addr().unwrap(), addr);
        // Non-blocking: nothing waits to be accepted.
        assert_eq!(
            theirs.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let other: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let error = take_listener(OwnedFd::from(ours), other).unwrap_err();
        assert_eq!(
            error,
            format!("the listener for 127.0.0.1:1 is bound to {addr}")
        );
        let (pipe, _) = io::pipe().unwrap();
        let error = take_listener(OwnedFd::from(pipe), other).unwrap_err();
        assert!(
            error.starts_with("the listener for 127.0.0.1:1 is no socket: "),
            "{error}"
        );
    }
}
