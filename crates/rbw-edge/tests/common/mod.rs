//! What the spawn tests share: the test as the launcher of a real `rbw-edge` process, its log, and a
//! plain HTTP client over TCP.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rbw_edge_core::BUILD_IDENTITY;
use rbw_http::{ReceivedReply, ReplyError, ReplyParser, ReplyProgress};
use rbw_ipc::{
    CHILD_FRAME_LIMIT, Chain, EdgeConfig, Hello, Limits, LogCategory, LogLevel, Message,
    MessageReader, NodeLink, RecvError, Role, Subnet, write_message,
};

/// Long enough that a loaded machine does not trip it, short enough that a hang fails the test.
pub const PATIENCE: Duration = Duration::from_secs(120);

/// Core's `MAX_BODY_SIZE` (`core:src/httpserver.h:82`).
pub const MAX_BODY_SIZE: usize = 32 * 1024 * 1024;

/// Which program a test starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binary {
    /// The product: `rbw-edge`, which has no handler at this step.
    Product,
    /// The example `rbw-edge-test-handlers`: the same `main` with a few handlers registered.
    TestHandlers,
}

impl Binary {
    fn path(self) -> PathBuf {
        match self {
            Self::Product => PathBuf::from(env!("CARGO_BIN_EXE_rbw-edge")),
            Self::TestHandlers => {
                // target/<profile>/deps/<test> to target/<profile>/examples/<example>
                let test = std::env::current_exe().unwrap();
                let example = test
                    .parent()
                    .and_then(|deps| deps.parent())
                    .unwrap()
                    .join("examples/rbw-edge-test-handlers");
                assert!(
                    example.is_file(),
                    "{} is missing: `cargo test -p rbw-edge --test <name>` builds no examples, add \
                     `--example rbw-edge-test-handlers`",
                    example.display()
                );
                example
            }
        }
    }
}

/// A configuration with one listener on an IPv4 loopback port of the kernel's choice, four workers,
/// no idle timeout and the `http` and `rpc` debug lines on.
pub fn config() -> EdgeConfig {
    EdgeConfig {
        chain: Chain::Regtest,
        client_name: "Test Core".into(),
        binds: vec!["127.0.0.1:0".parse().unwrap()],
        allow: Vec::new(),
        auth: Vec::new(),
        cookie: None,
        whitelist: Vec::new(),
        whitelist_default: false,
        limits: Limits {
            rpc_threads: 4,
            rpc_work_queue: 16,
            rpc_server_timeout: 0,
            rpc_max_connections: 16,
        },
        node: NodeLink::Unix {
            path: PathBuf::from("/nonexistent/rpc.sock"),
        },
        node_health: None,
        log: ["http", "rpc"]
            .into_iter()
            .map(|name| LogCategory {
                name: name.into(),
                level: LogLevel::Debug,
            })
            .collect(),
        log_path: PathBuf::from("/nonexistent/regtest/debug.log"),
        log_ips: false,
    }
}

/// An `-rpcallowip` entry.
pub fn subnet(addr: IpAddr, prefix: u8) -> Subnet {
    Subnet { addr, prefix }
}

/// Whether this machine has an IPv6 loopback address to bind.
pub fn has_ipv6_loopback() -> bool {
    TcpListener::bind("[::1]:0").is_ok()
}

/// An address of this machine that is not loopback, if it has one: the source address the system
/// would use towards another network. Nothing is sent.
pub fn own_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// A running edge and the launcher's end of its control channel. Dropping it kills the process.
pub struct Edge {
    child: Option<Child>,
    /// The launcher's end of the control channel.
    pub launcher: Option<UnixStream>,
    reader: MessageReader,
    log: Arc<Mutex<Vec<Vec<u8>>>>,
    log_thread: Option<JoinHandle<()>>,
}

impl Edge {
    /// Starts the program with a socket pair's end as its standard input, its standard output closed
    /// and its standard error collected. Nothing is said yet.
    pub fn spawn(binary: Binary) -> Self {
        let (launcher, child_end) = UnixStream::pair().unwrap();
        let mut child = {
            let mut command = Command::new(binary.path());
            command
                .env_clear()
                .stdin(Stdio::from(OwnedFd::from(child_end)))
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            command.spawn().unwrap()
            // The command, and with it this process's copy of the child's end, is dropped here.
        };
        let stderr = child.stderr.take().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log_thread = {
            let log = Arc::clone(&log);
            thread::spawn(move || {
                for line in BufReader::new(stderr).split(b'\n') {
                    let Ok(line) = line else { break };
                    log.lock().unwrap().push(line);
                }
            })
        };
        let reader = MessageReader::new(launcher.try_clone().unwrap(), CHILD_FRAME_LIMIT);
        Self {
            child: Some(child),
            launcher: Some(launcher),
            reader,
            log,
            log_thread: Some(log_thread),
        }
    }

    /// Starts the program, exchanges the hellos and sends the configuration. The answer is still to
    /// be read.
    pub fn configure(binary: Binary, config: EdgeConfig) -> Self {
        let mut edge = Self::spawn(binary);
        edge.send(&Message::Hello(Hello::new(Role::Launcher, BUILD_IDENTITY)));
        match edge.recv() {
            Ok(Message::Hello(hello)) => hello.check(Role::Edge, BUILD_IDENTITY).unwrap(),
            other => panic!("no hello from the edge: {other:?}\n{}", edge.log_text()),
        }
        edge.send(&Message::EdgeConfig(Box::new(config)));
        edge
    }

    /// [`Self::configure`], and the addresses of `listeners_bound`.
    pub fn start(binary: Binary, config: EdgeConfig) -> (Self, Vec<SocketAddr>) {
        let mut edge = Self::configure(binary, config);
        match edge.recv() {
            Ok(Message::ListenersBound { addrs }) => (edge, addrs),
            other => panic!("no listeners_bound: {other:?}\n{}", edge.log_text()),
        }
    }

    /// [`Self::start`] with one listener: its address.
    pub fn start_one(binary: Binary, config: EdgeConfig) -> (Self, SocketAddr) {
        let (edge, addrs) = Self::start(binary, config);
        assert_eq!(addrs.len(), 1, "{addrs:?}");
        (edge, addrs[0])
    }

    /// Sends a control message as the launcher.
    pub fn send(&self, message: &Message) {
        write_message(self.launcher.as_ref().unwrap(), message).unwrap();
    }

    /// Reads the edge's next control message.
    pub fn recv(&mut self) -> Result<Message, RecvError> {
        self.reader.read_message(Some(PATIENCE))
    }

    /// Closes the launcher's end for writing: to the edge, the launcher is gone.
    pub fn launcher_goes_away(&mut self) {
        let launcher = self.launcher.take().unwrap();
        launcher.shutdown(Shutdown::Both).unwrap();
    }

    /// Waits for the process to end and for its log to be complete.
    pub fn wait_exit(&mut self) -> ExitStatus {
        let mut child = self.child.take().unwrap();
        let deadline = Instant::now() + PATIENCE;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the edge did not exit\n{}", self.log_text());
            }
            thread::sleep(Duration::from_millis(10));
        };
        if let Some(log_thread) = self.log_thread.take() {
            log_thread.join().unwrap();
        }
        status
    }

    /// Sends `shutdown`, expects exit status 0, checks every log line against the contract and
    /// returns the log.
    pub fn shutdown(mut self) -> Vec<String> {
        self.send(&Message::Shutdown);
        let status = self.wait_exit();
        assert!(status.success(), "{status:?}\n{}", self.log_text());
        self.checked_log()
    }

    /// The log so far, one string per line (bytes that are not UTF-8 replaced).
    pub fn log_lines(&self) -> Vec<String> {
        let log = self.log.lock().unwrap();
        log.iter()
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect()
    }

    /// The raw log lines so far.
    pub fn log_bytes(&self) -> Vec<Vec<u8>> {
        self.log.lock().unwrap().clone()
    }

    /// The log so far as one text, for failure messages.
    pub fn log_text(&self) -> String {
        format!("--- edge log ---\n{}\n---", self.log_lines().join("\n"))
    }

    /// The log, after checking that every line is `<category> <level> <message>` of the contract in
    /// the crate docs of `rbw-edge-core`, with no control byte in it.
    pub fn checked_log(&self) -> Vec<String> {
        for line in self.log_bytes() {
            let text = String::from_utf8_lossy(&line).into_owned();
            let mut parts = line.splitn(3, |&c| c == b' ');
            let category = parts.next().unwrap_or_default();
            let level = parts.next().unwrap_or_default();
            let message = parts.next();
            assert!(
                [&b"http"[..], b"rpc", b"all"].contains(&category),
                "{text:?}"
            );
            assert!(
                [&b"debug"[..], b"info", b"warning", b"error"].contains(&level),
                "{text:?}"
            );
            assert!(message.is_some(), "{text:?}");
            assert!(!line.iter().any(|&c| c < 32 || c == 127), "{text:?}");
        }
        self.log_lines()
    }

    /// How many log lines contain `what`.
    pub fn count_log(&self, what: &str) -> usize {
        self.log_lines()
            .iter()
            .filter(|line| line.contains(what))
            .count()
    }

    /// Waits until at least `count` log lines contain `what`; the first of them.
    pub fn wait_log_count(&self, what: &str, count: usize) -> String {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let lines = self.log_lines();
            let mut found = lines.iter().filter(|line| line.contains(what));
            let first = found.next().cloned();
            if let Some(first) = first
                && found.count() + 1 >= count
            {
                return first;
            }
            assert!(
                Instant::now() < deadline,
                "no {count} log line(s) with {what:?}\n{}",
                self.log_text()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Waits until a log line contains `what`; that line.
    pub fn wait_log(&self, what: &str) -> String {
        self.wait_log_count(what, 1)
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// How a client's connection looks when nothing more can be read from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The server closed: a read gave 0 bytes.
    Closed,
    /// The server closed while bytes it had not read were waiting, which the system reports as a
    /// reset.
    Reset,
}

/// A plain HTTP client on a TCP connection.
pub struct Http {
    /// The connection.
    pub stream: TcpStream,
    /// Bytes read from it that belong to the next reply.
    pending: Vec<u8>,
}

impl Http {
    /// Connects, with [`PATIENCE`] as the limit of every read and write.
    pub fn connect(addr: SocketAddr) -> Self {
        Self::try_connect(addr, PATIENCE).unwrap_or_else(|| panic!("cannot connect to {addr}"))
    }

    /// [`Self::connect`] with its own limit for the connecting; `None` when it fails.
    pub fn try_connect(addr: SocketAddr, limit: Duration) -> Option<Self> {
        let stream = TcpStream::connect_timeout(&addr, limit).ok()?;
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_write_timeout(Some(PATIENCE)).unwrap();
        stream.set_nodelay(true).unwrap();
        Some(Self {
            stream,
            pending: Vec::new(),
        })
    }

    /// The client's own port, which the server's log lines carry.
    pub fn port(&self) -> u16 {
        self.stream.local_addr().unwrap().port()
    }

    /// Writes all of `bytes`.
    pub fn send(&mut self, bytes: impl AsRef<[u8]>) {
        self.stream.write_all(bytes.as_ref()).unwrap();
    }

    /// Reads one reply, or says why there is none.
    pub fn try_reply(&mut self) -> Result<ReceivedReply, ReplyError> {
        let mut parser = ReplyParser::new(u64::MAX, false);
        let mut buf = vec![0u8; 1 << 16];
        loop {
            if !self.pending.is_empty() {
                let chunk = std::mem::take(&mut self.pending);
                if let ReplyProgress::Complete { reply, consumed } = parser.feed(&chunk)? {
                    self.pending = chunk[consumed..].to_vec();
                    return Ok(reply);
                }
            }
            match self.stream.read(&mut buf) {
                Ok(0) => return parser.finish(),
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(error) if error.kind() == ErrorKind::ConnectionReset => return parser.finish(),
                Err(error) => panic!("reading a reply: {error}"),
            }
        }
    }

    /// Reads one reply.
    pub fn reply(&mut self) -> ReceivedReply {
        self.try_reply().unwrap()
    }

    /// Sends a request and reads its reply.
    pub fn request(&mut self, bytes: impl AsRef<[u8]>) -> ReceivedReply {
        self.send(bytes);
        self.reply()
    }

    /// Waits for the server to close the connection; no byte may come before that.
    pub fn end(&mut self) -> End {
        assert!(self.pending.is_empty(), "unread bytes: {:?}", self.pending);
        let mut buf = [0u8; 1024];
        match self.stream.read(&mut buf) {
            Ok(0) => End::Closed,
            Ok(n) => panic!(
                "bytes where the end was expected: {:?}",
                String::from_utf8_lossy(&buf[..n])
            ),
            Err(error) if error.kind() == ErrorKind::ConnectionReset => End::Reset,
            Err(error) => panic!("waiting for the server to close: {error}"),
        }
    }

    /// Whether the connection is open with nothing to read, for as long as `quiet`.
    pub fn is_quiet_for(&mut self, quiet: Duration) -> bool {
        self.stream.set_read_timeout(Some(quiet)).unwrap();
        let mut buf = [0u8; 1];
        let result = self.stream.peek(&mut buf);
        self.stream.set_read_timeout(Some(PATIENCE)).unwrap();
        match result {
            Err(error) => matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            Ok(_) => false,
        }
    }
}

/// Says in the test run's own output, which the test harness does not capture, what a test found on
/// this machine and therefore did or did not check.
pub fn note(text: &str) {
    let _ = std::io::stderr().write_all(format!("NOTE: {text}\n").as_bytes());
}

/// `GET <path> HTTP/1.1` with a `Host` header and nothing else.
pub fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n")
}

/// The first value of a reply header, as text.
pub fn header<'a>(reply: &'a ReceivedReply, name: &str) -> Option<&'a str> {
    reply.headers.find_first_str(name.as_bytes())
}

/// Asserts a reply's status and body.
#[track_caller]
pub fn assert_reply(reply: &ReceivedReply, status: u16, body: &[u8]) {
    assert_eq!(
        (reply.status, String::from_utf8_lossy(&reply.body)),
        (status, String::from_utf8_lossy(body)),
        "{reply:?}"
    );
}
