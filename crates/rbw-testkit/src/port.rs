//! TCP ports for tests.

use std::fs;
use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process;
use std::sync::atomic::{AtomicU16, Ordering};

/// A TCP port nothing listens on, for a listener that is made a moment later, or for one that is closed and made again.
/// It is taken from below the range the kernel hands out by itself, so that no other test's listener or connection on a
/// port of the kernel's choosing (every fake node has one) can get it in between, and each call gives another one.
/// Where that range cannot be read or leaves no room, it is the kernel's pick, let go of again.
///
/// The port is not bound to try it: a process that another test starts just then has a copy of the listener until it
/// runs its program, and the port would still be taken when the caller binds it.
pub fn free_port() -> io::Result<u16> {
    /// Below it are the ports of the chains.
    const FIRST: u16 = 12_000;
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let range = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap_or_default();
    let lowest: Option<u16> = range
        .split_whitespace()
        .next()
        .and_then(|low| low.parse().ok());
    let room = lowest.and_then(|lowest| lowest.checked_sub(FIRST));
    if let Some(room) = room.filter(|room| *room > 2_000) {
        let start = u16::try_from(process::id() % u32::from(room)).unwrap_or(0);
        for _ in 0..room {
            let step = NEXT.fetch_add(1, Ordering::Relaxed);
            let port = FIRST + start.wrapping_add(step) % room;
            match TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => return Ok(port),
                _ => {}
            }
        }
    }
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    Ok(listener.local_addr()?.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_call_gives_another_port_that_can_be_bound() {
        let ports = [(); 5].map(|()| free_port().unwrap());
        let mut held = Vec::new();
        for port in ports {
            held.push(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
        }
        assert!(!ports.contains(&free_port().unwrap()));
    }
}
