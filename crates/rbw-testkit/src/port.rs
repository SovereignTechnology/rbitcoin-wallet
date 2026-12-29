//! TCP ports for tests.

use std::fs;
use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process;
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;
use std::time::Duration;

/// A TCP port nothing listens on, for a listener that is made a moment later, or for one that is closed and made again.
/// It is taken from below the range the kernel hands out by itself, so that no other test's listener or connection on a
/// port of the kernel's choosing (every fake node has one) can get it in between, and each call gives another one.
/// Where that range cannot be read or leaves no room, it is the kernel's pick, let go of again.
///
/// The port is bound to try it, and let go of. A process that another test starts just then has a copy of that listener
/// until it runs its program, and the port would still be taken when the caller binds it: so the port is given only once
/// nothing listens there any more.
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
            let free = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok();
            if free && refuses(port) {
                return Ok(port);
            }
        }
    }
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    Ok(listener.local_addr()?.port())
}

/// Whether connections to `port` are refused within a second or so.
fn refuses(port: u16) -> bool {
    const STEP: Duration = Duration::from_millis(5);
    let addr = (Ipv4Addr::LOCALHOST, port).into();
    (0..200).any(|_| match TcpStream::connect_timeout(&addr, STEP) {
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => true,
        _ => {
            thread::sleep(STEP);
            false
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn a_port_refuses_once_the_last_copy_of_its_listener_is_gone() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let copy = listener.try_clone().unwrap();
        drop(listener);
        let started = Instant::now();
        let held = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            drop(copy);
        });
        assert!(refuses(port));
        assert!(started.elapsed() >= Duration::from_millis(100));
        held.join().unwrap();
    }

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
