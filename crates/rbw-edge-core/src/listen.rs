//! Listening sockets and Core's words for socket errors: `HTTPServer::BindAndStartListening`
//! (`core:src/httpserver.cpp:708-794`) and the bind loop of `InitHTTPServer`
//! (`core:src/httpserver.cpp:1363-1387`).

use std::io;
use std::net::{SocketAddr, TcpListener};

use rustix::io::Errno;
use rustix::net::{
    AddressFamily, SocketFlags, SocketType, bind, ipproto, listen, socket_with, sockopt,
};

use crate::allow::{is_bind_any, to_string_addr_port};
use crate::log::{Category, Log};

/// The backlog Core asks for, `SOMAXCONN` (`core:src/httpserver.cpp:785`): 4096 in the C library's
/// header on Linux. The kernel cuts it to `net.core.somaxconn`. Connections beyond
/// `-rpcmaxconnections` wait here (`core:src/httpserver.cpp:1008-1016`).
const SOMAXCONN: i32 = 4096;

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

/// Port of `HTTPServer::BindAndStartListening` (`core:src/httpserver.cpp:708-794`) with the socket
/// that `CreateSockOS` makes for it (`core:src/netbase.cpp:522-575`): a non-blocking TCP socket with
/// `TCP_NODELAY` and `SO_REUSEADDR`, and `IPV6_V6ONLY` on an IPv6 address, bound and listening. The
/// error is Core's text, `client_name` being its `CLIENT_NAME`. A second listener on a taken address
/// fails with `EADDRINUSE` whatever its options are
/// (`core:test/functional/interface_http.py:186-195`).
pub(crate) fn bind_and_start_listening(
    to: SocketAddr,
    client_name: &str,
    log: &Log,
) -> Result<TcpListener, String> {
    let name = to_string_addr_port(to);
    let family = match to {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let sock = socket_with(
        family,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        Some(ipproto::TCP),
    )
    .map_err(|e| format!("Cannot create {name} listen socket: {}", errno_string(e)))?;
    // Core's line for a failure here is in its `net` category, which the edge does not have.
    let _ = sockopt::set_tcp_nodelay(&sock, true);

    // Allow binding if the port is still in TIME_WAIT state after
    // the program was closed and restarted.
    if let Err(e) = sockopt::set_socket_reuseaddr(&sock, true) {
        log.debug(Category::Http, || {
            let error = errno_string(e);
            format!("Cannot set SO_REUSEADDR on {name} listen socket: {error}, continuing anyway")
        });
    }
    // some systems don't have IPV6_V6ONLY but are always v6only; others do have the option
    // and enable it by default or not. Try to enable it, if possible.
    if to.is_ipv6()
        && let Err(e) = sockopt::set_ipv6_v6only(&sock, true)
    {
        log.debug(Category::Http, || {
            let error = errno_string(e);
            format!("Cannot set IPV6_V6ONLY on {name} listen socket: {error}, continuing anyway")
        });
    }

    if let Err(e) = bind(&sock, &to) {
        return Err(if e == Errno::ADDRINUSE {
            format!(
                "Unable to bind to {name} on this computer. {client_name} is probably already running."
            )
        } else {
            format!(
                "Unable to bind to {name} on this computer (bind returned error {})",
                errno_string(e)
            )
        });
    }
    // Listen for incoming connections
    listen(&sock, SOMAXCONN)
        .map_err(|e| format!("Cannot listen on {name}: {}", errno_string(e)))?;
    Ok(TcpListener::from(sock))
}

fn errno_string(errno: Errno) -> String {
    network_error_string(&io::Error::from(errno))
}

/// Port of the bind loop of `InitHTTPServer` (`core:src/httpserver.cpp:1363-1387`): every address is
/// tried, a failure is a warning, and only when none is bound does start-up fail, which the empty
/// result says; the caller logs Core's error for it. `binds` are the launcher's resolved addresses
/// (Core's `GetBindAddresses` and `Lookup`, `core:src/httpserver.cpp:208-239`, `:1368`), so the
/// warnings about `-rpcbind` without `-rpcallowip` (`:222`, `:225`) and a failed lookup (`:1380`) are
/// the launcher's to write.
pub(crate) fn bind_all(binds: &[SocketAddr], client_name: &str, log: &Log) -> Vec<TcpListener> {
    let mut listeners = Vec::new();
    for &addr in binds {
        // Core prints the option's host text here; the edge has the resolved address.
        log.info(format!(
            "Binding RPC on address {} port {}",
            addr.ip(),
            addr.port()
        ));
        if is_bind_any(addr.ip()) {
            log.warning(
                "The RPC server is not safe to expose to untrusted networks such as the public internet",
            );
        }
        match bind_and_start_listening(addr, client_name, log) {
            Ok(listener) => listeners.push(listener),
            Err(error) => log.warning(format!(
                "Binding RPC on address {} failed: {error}",
                to_string_addr_port(addr)
            )),
        }
    }
    listeners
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
            errno_string(Errno::ADDRINUSE),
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

    /// The parts of `http_server_socket_tests` about binding
    /// (`core:src/test/httpserver_tests.cpp:806-814`), on a real socket, and the texts of
    /// `core:src/httpserver.cpp:774`.
    #[test]
    fn a_listener_binds_and_a_second_on_its_address_is_refused() {
        let log = Log::new();
        let any_port: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let first = bind_and_start_listening(any_port, "Test Core", &log).unwrap();
        let taken = first.local_addr().unwrap();
        assert_ne!(taken.port(), 0);
        let error = bind_and_start_listening(taken, "Test Core", &log).unwrap_err();
        assert_eq!(
            error,
            format!(
                "Unable to bind to {taken} on this computer. Test Core is probably already running."
            )
        );
        // `bind_all` goes on after a failure and keeps what bound.
        let listeners = bind_all(&[taken, any_port], "Test Core", &log);
        assert_eq!(listeners.len(), 1);
        // An address this machine does not have: Core's other bind text.
        let foreign: SocketAddr = "192.0.2.1:0".parse().unwrap();
        let error = bind_and_start_listening(foreign, "Test Core", &log).unwrap_err();
        assert!(
            error.starts_with(
                "Unable to bind to 192.0.2.1:0 on this computer (bind returned error "
            ),
            "{error}"
        );
    }
}
