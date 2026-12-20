//! The RPC server's listening sockets (`spec/01-transport.md` TR-001, `spec/07-launcher.md` LA-211): the bind loop of
//! Core's `InitHTTPServer` (`core:src/httpserver.cpp:1363-1387`) and `HTTPServer::BindAndStartListening`
//! (`core:src/httpserver.cpp:708-794`), here in the launcher.
//!
//! The launcher binds and the edge accepts. The launcher is the process that clients and Core's tests know as
//! `bitcoind`, and Core's `rpc_bind.py` looks for the RPC server's listening sockets among the descriptors of that very
//! process (`core:test/functional/test_framework/netutil.py:97-107`). So the launcher binds each address as Core does,
//! with Core's log lines in Core's order, hands each socket to the edge (`listener`, `spec/06-security.md` SE-023), and
//! keeps its own copy until the edge has stopped (LA-010). The edge, which faces the network, never binds or listens:
//! its seccomp filter denies both (`spec/06-security.md` §7).
//!
//! The launcher never accepts on its copies, reads from them or waits on them: [`RpcListeners`] has no way to. The one
//! thing done with a copy is to hand it to the edge. The descriptors go from the launcher to the edge and never back.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::net::{
    AddressFamily, SocketFlags, SocketType, bind, ipproto, listen, socket_with, sockopt,
};

use crate::edge_config::LogLine;
use crate::files::sys_error_string;
use crate::log::Level;
use crate::managed::bind_error;
use crate::netaddr::lookup_numeric;

/// The backlog Core asks for, `SOMAXCONN` (`core:src/httpserver.cpp:785`): 4096 in the C library's header on Linux.
/// The kernel cuts it to `net.core.somaxconn`. Connections beyond `-rpcmaxconnections` wait here
/// (`core:src/httpserver.cpp:1008-1016`), and so do those that come before the edge accepts.
const SOMAXCONN: i32 = 4096;

/// What binds one address of the RPC server: [`RpcListeners`] in the product, a stand-in in a test.
pub trait Binder {
    /// Binds `to` and listens on it, as `BindAndStartListening` does: the address bound, with the kernel's port where
    /// 0 was asked, or Core's reason why not, for the warning `Binding RPC on address %s failed: %s`.
    fn bind(&mut self, to: SocketAddr, client_name: &str) -> Result<SocketAddr, Vec<u8>>;
}

/// The RPC server's listening sockets, in the order they were bound: the launcher's copies (module documentation).
#[derive(Debug, Default)]
pub struct RpcListeners {
    held: Vec<(SocketAddr, OwnedFd)>,
}

impl RpcListeners {
    /// None yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The addresses, in order.
    pub fn addrs(&self) -> Vec<SocketAddr> {
        self.held.iter().map(|(addr, _)| *addr).collect()
    }

    /// Whether nothing is bound.
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Each address with its socket, to be handed to the edge. The socket is lent, not given: the launcher's copy
    /// stays where it is.
    pub(crate) fn to_hand(&self) -> impl Iterator<Item = (SocketAddr, BorrowedFd<'_>)> {
        self.held.iter().map(|(addr, fd)| (*addr, fd.as_fd()))
    }
}

impl Binder for RpcListeners {
    fn bind(&mut self, to: SocketAddr, client_name: &str) -> Result<SocketAddr, Vec<u8>> {
        let socket = bind_and_start_listening(to, client_name)?;
        // The address as the socket has it: the kernel's port where 0 was asked.
        let listener = TcpListener::from(socket);
        let bound = listener.local_addr().map_err(|error| {
            let reason = sys_error_string(&error);
            format!("Cannot read the address of the {to} listen socket: {reason}").into_bytes()
        })?;
        self.held.push((bound, OwnedFd::from(listener)));
        Ok(bound)
    }
}

fn errno_text(errno: rustix::io::Errno) -> String {
    sys_error_string(&io::Error::from(errno))
}

/// Port of `HTTPServer::BindAndStartListening` (`core:src/httpserver.cpp:708-794`) with the socket that `CreateSockOS`
/// makes for it (`core:src/netbase.cpp:522-575`): a non-blocking TCP socket with `TCP_NODELAY` and `SO_REUSEADDR`, and
/// `IPV6_V6ONLY` on an IPv6 address, bound and listening, closed on `exec`. The error is Core's text. Core's name for
/// the address, `ToStringAddrPort`, is the standard library's for every address `lookup_numeric` gives: no IPv4
/// address in IPv6, no zone.
///
/// A failure to set one of the three options is not an error, as in Core. Core logs the last two at debug level in
/// its `http` category and the first in its `net` category; the launcher has no debug lines and logs none of them.
fn bind_and_start_listening(to: SocketAddr, client_name: &str) -> Result<OwnedFd, Vec<u8>> {
    let family = match to {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let socket = socket_with(
        family,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        Some(ipproto::TCP),
    )
    .map_err(|errno| {
        format!("Cannot create {to} listen socket: {}", errno_text(errno)).into_bytes()
    })?;
    let _ = sockopt::set_tcp_nodelay(&socket, true);
    // Allow binding if the port is still in TIME_WAIT state after
    // the program was closed and restarted.
    let _ = sockopt::set_socket_reuseaddr(&socket, true);
    // some systems don't have IPV6_V6ONLY but are always v6only; others do have the option
    // and enable it by default or not. Try to enable it, if possible.
    if to.is_ipv6() {
        let _ = sockopt::set_ipv6_v6only(&socket, true);
    }
    bind(&socket, &to).map_err(|errno| bind_error(to, &io::Error::from(errno), client_name))?;
    // Listen for incoming connections
    listen(&socket, SOMAXCONN)
        .map_err(|errno| format!("Cannot listen on {to}: {}", errno_text(errno)).into_bytes())?;
    Ok(socket)
}

/// Port of the bind loop of `InitHTTPServer` (`core:src/httpserver.cpp:1363-1387`) over what `GetBindAddresses` names
/// (`:208-239`): each endpoint is a host as the option gave it and its port. Core's lines go to `log` in Core's order:
/// for each endpoint `Binding RPC on address %s port %i` with the host as given, then the warning for a host that does
/// not resolve (`:1380`), or the warning for an address that binds every interface (`:1370-1372`) and, if the bind
/// fails, the warning with its reason (`:1375`). Every endpoint is tried. `Ok` holds the addresses bound, in order; when
/// none is, `Err` is Core's error line for it (`:1385`), which the caller logs last before Core's failed start.
pub(crate) fn bind_endpoints(
    endpoints: &[(String, u16)],
    client_name: &str,
    binder: &mut dyn Binder,
    log: &mut Vec<LogLine>,
) -> Result<Vec<SocketAddr>, LogLine> {
    let mut bound = Vec::new();
    for (host, port) in endpoints {
        log.push((
            Level::Info,
            format!("Binding RPC on address {host} port {port}").into_bytes(),
        ));
        let Some(addr) = lookup_numeric(host, *port) else {
            log.push((
                Level::Warning,
                format!("Could not bind RPC on address {host} port {port}: Address lookup failed.")
                    .into_bytes(),
            ));
            continue;
        };
        // Core's `CNetAddr::IsBindAny` (`core:src/netaddress.cpp:303-309`): `0.0.0.0` or `::`.
        if addr.ip().is_unspecified() {
            log.push((
                Level::Warning,
                b"The RPC server is not safe to expose to untrusted networks such as the public internet"
                    .to_vec(),
            ));
        }
        match binder.bind(addr, client_name) {
            Ok(addr) => bound.push(addr),
            Err(reason) => {
                let mut line = format!("Binding RPC on address {addr} failed: ").into_bytes();
                line.extend_from_slice(&reason);
                log.push((Level::Warning, line));
            }
        }
    }
    if bound.is_empty() {
        return Err((
            Level::Error,
            b"Unable to bind any endpoint for RPC server".to_vec(),
        ));
    }
    Ok(bound)
}

#[cfg(test)]
mod tests {
    use std::net::TcpStream;

    use super::*;

    fn endpoints(list: &[(&str, u16)]) -> Vec<(String, u16)> {
        list.iter()
            .map(|(host, port)| ((*host).to_owned(), *port))
            .collect()
    }

    fn texts(log: &[LogLine]) -> Vec<(Level, String)> {
        log.iter()
            .map(|(level, line)| (*level, String::from_utf8_lossy(line).into_owned()))
            .collect()
    }

    /// A socket bound here listens, is non-blocking and closed on `exec`, and an IPv6 one takes IPv6 alone
    /// (`core:src/httpserver.cpp:738`, `:750`, `:785`; `core:src/netbase.cpp:522-575`).
    #[test]
    fn a_listener_is_made_as_cores() {
        let mut held = RpcListeners::new();
        let bound = held
            .bind("127.0.0.1:0".parse().unwrap(), "Test Core")
            .unwrap();
        assert_ne!(bound.port(), 0);
        assert_eq!(held.addrs(), [bound]);
        let (_, fd) = held.to_hand().next().unwrap();
        assert!(sockopt::socket_reuseaddr(fd).unwrap());
        assert!(sockopt::tcp_nodelay(fd).unwrap());
        assert!(sockopt::socket_acceptconn(fd).unwrap());
        let flags = rustix::io::fcntl_getfd(fd).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        let status = rustix::fs::fcntl_getfl(fd).unwrap();
        assert!(status.contains(rustix::fs::OFlags::NONBLOCK));
        // The kernel completes a connection to it, whether or not anybody accepts.
        assert!(TcpStream::connect(bound).is_ok());
        if let Ok(v6) = held.bind("[::1]:0".parse().unwrap(), "Test Core") {
            let (_, fd) = held.to_hand().nth(1).unwrap();
            assert!(sockopt::ipv6_v6only(fd).unwrap(), "{v6}");
        }
    }

    /// Core's two reasons (`core:src/httpserver.cpp:774`, `:778`): a port that is taken, and an address this machine
    /// does not have.
    #[test]
    fn a_failed_bind_has_cores_reason() {
        let mut held = RpcListeners::new();
        let taken = held
            .bind("127.0.0.1:0".parse().unwrap(), "Test Core")
            .unwrap();
        let error = held.bind(taken, "Test Core").unwrap_err();
        assert_eq!(
            String::from_utf8(error).unwrap(),
            format!(
                "Unable to bind to {taken} on this computer. Test Core is probably already running."
            )
        );
        // TEST-NET-1: not an address of this machine.
        let foreign: SocketAddr = "192.0.2.1:0".parse().unwrap();
        let error = String::from_utf8(held.bind(foreign, "Test Core").unwrap_err()).unwrap();
        assert!(
            error.starts_with(
                "Unable to bind to 192.0.2.1:0 on this computer (bind returned error "
            ),
            "{error}"
        );
        assert!(error.ends_with(')'), "{error}");
        // Neither failure left a socket behind.
        assert_eq!(held.addrs(), [taken]);
    }

    /// A stand-in that binds what it is not told to refuse, with the reason it is given.
    struct Refusing(Vec<(SocketAddr, &'static str)>);

    impl Binder for Refusing {
        fn bind(&mut self, to: SocketAddr, _: &str) -> Result<SocketAddr, Vec<u8>> {
            match self.0.iter().find(|(refused, _)| *refused == to) {
                Some((_, reason)) => Err(reason.as_bytes().to_vec()),
                None => Ok(to),
            }
        }
    }

    /// `core:src/httpserver.cpp:1363-1387`: each endpoint's line, the host as the option gave it, and a failure is a
    /// warning after it; the next endpoint is tried.
    #[test]
    fn the_lines_come_in_cores_order_and_one_bound_is_enough() {
        let mut log = Vec::new();
        let mut binder = Refusing(vec![("[::1]:18443".parse().unwrap(), "busy")]);
        let bound = bind_endpoints(
            &endpoints(&[("::1", 18443), ("127.0.0.1", 18443)]),
            "Test Core",
            &mut binder,
            &mut log,
        );
        assert_eq!(bound, Ok(vec!["127.0.0.1:18443".parse().unwrap()]));
        assert_eq!(
            texts(&log),
            [
                (
                    Level::Info,
                    "Binding RPC on address ::1 port 18443".to_owned()
                ),
                (
                    Level::Warning,
                    "Binding RPC on address [::1]:18443 failed: busy".to_owned()
                ),
                (
                    Level::Info,
                    "Binding RPC on address 127.0.0.1 port 18443".to_owned()
                ),
            ]
        );
    }

    /// The warning about every interface comes for `0.0.0.0` and `::` alone, before the bind and whatever it gives
    /// (`core:src/httpserver.cpp:1370-1372`; `core:src/netaddress.cpp:303-309`). The host is printed as the option gave
    /// it, the address of a failure as Core's `ToStringAddrPort`.
    #[test]
    fn only_an_address_of_every_interface_is_not_safe_to_expose() {
        let mut log = Vec::new();
        let mut binder = Refusing(vec![("[::]:8332".parse().unwrap(), "no")]);
        let bound = bind_endpoints(
            &endpoints(&[
                ("0.0.0.0", 8332),
                ("::", 8332),
                ("10.1.2.3", 8332),
                ("::ffff:127.0.0.2", 8332),
            ]),
            "Test Core",
            &mut binder,
            &mut log,
        );
        assert_eq!(
            bound,
            Ok(vec![
                "0.0.0.0:8332".parse().unwrap(),
                "10.1.2.3:8332".parse().unwrap(),
                "127.0.0.2:8332".parse().unwrap(),
            ])
        );
        let unsafe_line = "The RPC server is not safe to expose to untrusted networks such as the public internet";
        assert_eq!(
            texts(&log),
            [
                (
                    Level::Info,
                    "Binding RPC on address 0.0.0.0 port 8332".to_owned()
                ),
                (Level::Warning, unsafe_line.to_owned()),
                (
                    Level::Info,
                    "Binding RPC on address :: port 8332".to_owned()
                ),
                (Level::Warning, unsafe_line.to_owned()),
                (
                    Level::Warning,
                    "Binding RPC on address [::]:8332 failed: no".to_owned()
                ),
                (
                    Level::Info,
                    "Binding RPC on address 10.1.2.3 port 8332".to_owned()
                ),
                (
                    Level::Info,
                    "Binding RPC on address ::ffff:127.0.0.2 port 8332".to_owned()
                ),
            ]
        );
    }

    /// A host that does not resolve without a name lookup is Core's warning after its own line (`:1380`); with nothing
    /// bound at all the result is Core's error (`:1385`), whatever the reasons were.
    #[test]
    fn nothing_bound_is_cores_error() {
        let mut log = Vec::new();
        let mut binder = Refusing(vec![("127.0.0.1:1".parse().unwrap(), "taken")]);
        let bound = bind_endpoints(
            &endpoints(&[("localhost", 18443), ("127.0.0.1", 1)]),
            "Test Core",
            &mut binder,
            &mut log,
        );
        assert_eq!(
            bound,
            Err((
                Level::Error,
                b"Unable to bind any endpoint for RPC server".to_vec()
            ))
        );
        assert_eq!(
            texts(&log),
            [
                (
                    Level::Info,
                    "Binding RPC on address localhost port 18443".to_owned()
                ),
                (
                    Level::Warning,
                    "Could not bind RPC on address localhost port 18443: Address lookup failed."
                        .to_owned()
                ),
                (
                    Level::Info,
                    "Binding RPC on address 127.0.0.1 port 1".to_owned()
                ),
                (
                    Level::Warning,
                    "Binding RPC on address 127.0.0.1:1 failed: taken".to_owned()
                ),
            ]
        );
    }

    /// The real sockets through the loop: a port this process holds already is Core's warning with Core's reason, and
    /// the other address is bound and kept.
    #[test]
    fn a_busy_port_is_a_warning_and_the_rest_is_bound() {
        let busy = TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = busy.local_addr().unwrap();
        let mut held = RpcListeners::new();
        let mut log = Vec::new();
        let bound = bind_endpoints(
            &endpoints(&[("127.0.0.1", taken.port()), ("127.0.0.1", 0)]),
            "Test Core",
            &mut held,
            &mut log,
        )
        .unwrap();
        assert_eq!(bound.len(), 1);
        assert_ne!(bound[0].port(), 0);
        assert_eq!(held.addrs(), bound);
        assert_eq!(
            texts(&log)[1],
            (
                Level::Warning,
                format!(
                    "Binding RPC on address {taken} failed: Unable to bind to {taken} on this computer. Test Core is probably already running."
                )
            )
        );
    }
}
