//! What the edge and the chain are left with of the network (`spec/06-security.md` §7), through the functions that the two
//! programs call (`rbw_sandbox::confine_edge`, `confine_chain`), applied in a child process and tried from inside it:
//! the node, on a unix socket or a TCP port, and nothing else. The one thing that stays possible, another unix socket that
//! has a path, is tried too, so that the text which names it stays true.
//!
//! The test has its own `main`, not libtest's: libtest runs each test on a thread of its own, and the policy refuses a
//! process with more than one thread.
//!
//! With `RBW_SANDBOX_REQUIRE=1`, a mechanism the kernel lacks is a failure instead of a note, as in `wallet_policy.rs`.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::expect_used,
    clippy::unwrap_used,
    unsafe_code
)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{self, Command};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rbw_sandbox::{NodeAccess, Outcome, TokenRule, confine_chain, confine_edge, landlock_abi};

/// Which process the child plays and how it reaches the node: `edge unix`, `chain tcp`.
const CHILD: &str = "RBW_SANDBOX_NODE_CHILD";
const DIR: &str = "RBW_SANDBOX_NODE_DIR";
const NODE: &str = "RBW_SANDBOX_NODE_ADDR";
const OTHER: &str = "RBW_SANDBOX_NODE_OTHER";
const REQUIRE: &str = "RBW_SANDBOX_REQUIRE";

fn main() {
    match env::var(CHILD) {
        Ok(scenario) => child(&scenario),
        Err(_) => process::exit(parent()),
    }
}

// -- the child: confined, tries things, prints one line for each ----------------------------------------------------

fn say(name: &str, result: io::Result<()>) {
    let verdict = match result {
        Ok(()) => "ok".to_owned(),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "denied".to_owned(),
        Err(e) => format!("error {e}"),
    };
    println!("probe {name}: {verdict}");
}

fn errno(returned: i64) -> io::Result<()> {
    if returned < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn address(variable: &str) -> SocketAddr {
    let text = env::var(variable).expect("an address");
    text.parse().expect("an address")
}

fn sockaddr(addr: SocketAddr) -> libc::sockaddr_in {
    let SocketAddr::V4(addr) = addr else {
        panic!("not IPv4: {addr}")
    };
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: addr.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*addr.ip()).to_be(),
        },
        sin_zero: [0; 8],
    }
}

fn connect(socket: &TcpStream, to: &libc::sockaddr_in) -> io::Result<()> {
    let len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let to: *const libc::sockaddr_in = to;
    // SAFETY: `to` points at a `sockaddr_in` of the length given, alive for the call, which only reads it.
    errno(i64::from(unsafe {
        libc::connect(socket.as_raw_fd(), to.cast(), len)
    }))
}

/// Takes a connected socket off its connection, so that it can be connected again (`connect(2)`, `AF_UNSPEC`).
fn disconnect(socket: &TcpStream) -> io::Result<()> {
    let mut nowhere = sockaddr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    nowhere.sin_family = libc::AF_UNSPEC as libc::sa_family_t;
    connect(socket, &nowhere)
}

fn socket(family: i32, kind: i32, protocol: i32) -> io::Result<()> {
    // SAFETY: integers only.
    let fd = unsafe { libc::socket(family, kind, protocol) };
    if fd >= 0 {
        // SAFETY: the kernel has just made this descriptor, and nothing else owns it.
        unsafe { libc::close(fd) };
    }
    errno(i64::from(fd))
}

/// A client's connection to `listener`, both ends.
fn pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
    let client = TcpStream::connect(listener.local_addr().expect("address")).expect("a client");
    let (served, _) = listener.accept().expect("accept");
    (client, served)
}

fn child(scenario: &str) {
    let (program, link) = scenario.split_once(' ').expect("a scenario");
    let dir = env::var(DIR).expect("dir");
    let dir = Path::new(&dir);
    let (node, other) = (address(NODE), address(OTHER));

    // What the launcher hands the edge: a listening socket. Two clients are connected, one more waits.
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let (mut client, mut served) = pair(&listener);
    let (_second_client, second) = pair(&listener);
    let (_third_client, third) = pair(&listener);
    let _waiting =
        TcpStream::connect(listener.local_addr().expect("address")).expect("a client that waits");

    let access = match link {
        "unix" => NodeAccess::Unix,
        _ => NodeAccess::Tcp {
            addr: node,
            token: TokenRule::Nothing,
        },
    };
    let confined = match program {
        "edge" => confine_edge(access),
        _ => confine_chain(access),
    };
    let confinement = match confined {
        Ok(confinement) => confinement,
        Err(e) => {
            println!("probe confinement: error {e}");
            process::exit(3);
        }
    };
    for (name, outcome) in [
        ("calls", Some(&confinement.calls)),
        ("domain", Some(&confinement.domain)),
        ("paths", confinement.paths.as_ref()),
    ] {
        match outcome {
            Some(Outcome::Applied(what)) => println!("probe {name}: applied, {what}"),
            Some(Outcome::Unavailable(why)) => println!("probe {name}: unavailable, {why}"),
            None => println!("probe {name}: none"),
        }
    }

    let unix = |name: &str| UnixStream::connect(dir.join(name)).map(drop);
    say("node over unix", unix("node.sock"));
    // As after a connection that was lost.
    say("node over unix again", unix("node.sock"));
    say("other unix path", unix("other.sock"));
    // One end of a pair that is made for datagrams can be connected elsewhere.
    let out = UnixDatagram::pair().and_then(|(one, _other)| {
        one.connect(dir.join("datagrams.sock"))?;
        one.send(b"out").map(drop)
    });
    say("datagram from a pair", out);
    say("datagram socket", UnixDatagram::unbound().map(drop));
    say("node over tcp", TcpStream::connect(node).map(drop));
    say("node over tcp again", TcpStream::connect(node).map(drop));
    say("other tcp port", TcpStream::connect(other).map(drop));
    say("udp", UdpSocket::bind("127.0.0.1:0").map(drop));
    say(
        "mptcp",
        socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_MPTCP),
    );
    say("netlink", socket(libc::AF_NETLINK, libc::SOCK_RAW, 0));
    say("other family", socket(libc::AF_INET6, libc::SOCK_STREAM, 0));

    // Clients are served as before.
    let served_well = served
        .write_all(b"answer")
        .and_then(|()| client.read_exact(&mut [0; 6]))
        .and_then(|()| client.write_all(b"call"))
        .and_then(|()| served.read_exact(&mut [0; 4]));
    say("serve", served_well);
    say("accept", listener.accept().map(drop));

    // A client's socket does not become a way out.
    say("disconnect", disconnect(&second));
    say("reconnect to other", connect(&second, &sockaddr(other)));
    say("disconnect third", disconnect(&third));
    let to = sockaddr(other);
    let to: *const libc::sockaddr_in = &to;
    // SAFETY: the buffer and the address are alive for the call and as long as the lengths say; the call only reads them.
    let sent = unsafe {
        libc::sendto(
            third.as_raw_fd(),
            b"out".as_ptr().cast(),
            3,
            libc::MSG_FASTOPEN,
            to.cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    say("fast open", errno(sent as i64));

    // SAFETY: the process has one thread, and the child ends at once.
    let copy = unsafe { libc::fork() };
    if copy == 0 {
        // SAFETY: it ends the child and runs nothing of this program's.
        unsafe { libc::_exit(0) };
    }
    say("fork", errno(i64::from(copy)));
    say(
        "thread",
        thread::spawn(|| ())
            .join()
            .map_err(|_| io::Error::other("the thread panicked")),
    );
    say("other file", fs::read(dir.join("file")).map(drop));
    say("etc", fs::read_dir("/etc").map(drop));
    // Last: a filter that let it through would end the child here, without the last line.
    say("execve", Err(Command::new("/bin/true").exec()));
    println!("probe end: ok");
}

// -- the parent: runs the child, checks every line -------------------------------------------------------------------

/// Takes every connection and closes it, for as long as the test runs.
fn take_all<T: Send + 'static>(mut accept: impl FnMut() -> io::Result<T> + Send + 'static) {
    thread::spawn(move || while accept().is_ok() {});
}

fn parent() -> i32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let dir = env::temp_dir().join(format!("rbw-node-policy-{}-{nanos}", process::id()));
    fs::create_dir_all(&dir).expect("scratch");
    for name in ["node.sock", "other.sock"] {
        let listener = UnixListener::bind(dir.join(name)).expect("a unix socket");
        take_all(move || listener.accept());
    }
    fs::write(dir.join("file"), b"x").expect("a file");
    let datagrams = UnixDatagram::bind(dir.join("datagrams.sock")).expect("a unix socket");
    datagrams.set_nonblocking(true).expect("nonblocking");
    let mut got = [0; 8];
    let listen = || {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a TCP socket");
        let addr = listener.local_addr().expect("address");
        take_all(move || listener.accept());
        addr
    };
    let (node, other) = (listen(), listen());

    let mut failures = Vec::new();
    let mut checked = 0;
    for scenario in ["edge unix", "chain unix", "edge tcp", "chain tcp"] {
        let out = Command::new(env::current_exe().expect("test binary"))
            .env(CHILD, scenario)
            .env(DIR, &dir)
            .env(NODE, node.to_string())
            .env(OTHER, other.to_string())
            .output()
            .expect("child");
        let text = String::from_utf8_lossy(&out.stdout);
        let probes: BTreeMap<&str, &str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("probe "))
            .filter_map(|line| line.split_once(": "))
            .collect();
        let before = failures.len();
        if out.status.code() != Some(0) {
            failures.push(format!("the child ended with {}", out.status));
        }
        checked += judge(scenario, &probes, &mut failures);
        let calls = probes.get("calls").copied().unwrap_or("missing");
        // Read in any case, so that nothing is left for the next scenario. Without the filter it may arrive.
        if datagrams.recv(&mut got).is_ok() && calls.starts_with("applied") {
            failures.push(format!(
                "{scenario}: the child reached another socket with a datagram"
            ));
        }
        if failures.len() > before {
            eprintln!(
                "node_policy FAILED, {scenario}:\n{text}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    // The way that the children were refused is one: outside of the policy it leads here.
    let (one, _other) = UnixDatagram::pair().expect("a pair");
    one.connect(dir.join("datagrams.sock")).expect("connect");
    one.send(b"in").expect("send");
    let count = datagrams.recv(&mut got).expect("receive");
    assert_eq!(&got[..count], b"in");
    let _ = fs::remove_dir_all(&dir);
    for failure in &failures {
        eprintln!("node_policy FAILED {failure}");
    }
    if failures.is_empty() {
        println!("node_policy: {checked} checks passed");
    }
    i32::from(!failures.is_empty())
}

/// Checks what one child printed, and says how many of its lines were checked.
fn judge(scenario: &str, probes: &BTreeMap<&str, &str>, failures: &mut Vec<String>) -> usize {
    let (program, link) = scenario.split_once(' ').expect("a scenario");
    let require = env::var(REQUIRE).is_ok_and(|value| value == "1");
    let mut on = |mechanism: &str| {
        let state = probes.get(mechanism).copied().unwrap_or("missing");
        println!("node_policy: {scenario}: {mechanism}: {state}");
        let applied = state.starts_with("applied");
        if !applied && require {
            failures.push(format!("{scenario}: {mechanism}: {state}, and {REQUIRE}=1"));
        }
        applied
    };
    let calls = on("calls");
    on("domain");
    let paths = on("paths");
    // Before ABI 4 Landlock knows nothing of connections, and what only it refuses stays possible.
    let connections = paths && landlock_abi().is_ok_and(|abi| abi.is_some_and(|abi| abi >= 4));

    let mut want = vec![("serve", "ok"), ("thread", "ok"), ("end", "ok")];
    if calls {
        want.extend([
            ("udp", "denied"),
            ("mptcp", "denied"),
            ("netlink", "denied"),
            ("other family", "denied"),
            ("datagram from a pair", "denied"),
            ("datagram socket", "denied"),
            ("disconnect", "ok"),
            ("disconnect third", "ok"),
            ("fast open", "denied"),
            ("fork", "denied"),
            ("execve", "denied"),
            ("accept", if program == "edge" { "ok" } else { "denied" }),
        ]);
        if link == "unix" {
            want.extend([
                ("node over unix", "ok"),
                ("node over unix again", "ok"),
                // By its path, any unix socket can be reached (`spec/06-security.md` §12).
                ("other unix path", "ok"),
                ("node over tcp", "denied"),
                ("other tcp port", "denied"),
            ]);
        } else {
            want.extend([
                ("node over unix", "denied"),
                ("other unix path", "denied"),
                ("node over tcp", "ok"),
                ("node over tcp again", "ok"),
            ]);
        }
    }
    if connections {
        want.extend([
            ("reconnect to other", "denied"),
            ("other tcp port", "denied"),
        ]);
    } else {
        println!("node_policy: {scenario}: Landlock does not limit connections here");
    }
    if paths {
        want.extend([("other file", "denied"), ("etc", "denied")]);
    }
    for (name, verdict) in &want {
        let got = probes.get(name).copied();
        if got != Some(*verdict) {
            failures.push(format!("{scenario}: {name}: {got:?}, not {verdict}"));
        }
    }
    want.len()
}
