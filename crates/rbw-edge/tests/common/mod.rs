//! What the spawn tests share: the test as the launcher of a real `rbw-edge` process, its log, and a
//! plain HTTP client over TCP.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rbw_coreutil::encode_base64;
use rbw_edge_core::BUILD_IDENTITY;
use rbw_http::{ReceivedReply, ReplyError, ReplyParser, ReplyProgress};
use rbw_ipc::{
    AuthEntry, CHILD_FRAME_LIMIT, Chain, EdgeConfig, Hello, Limits, LogCategory, LogLevel, Message,
    MessageReader, NodeLink, RecvError, Role, Secret, Subnet, write_listener, write_message,
    write_worker_link,
};
use rbw_json::Value;
use rbw_testkit::{Answer, FakeNode, TempDir};

/// Long enough that a loaded machine does not trip it, short enough that a hang fails the test.
pub const PATIENCE: Duration = Duration::from_secs(120);

/// Core's `MAX_BODY_SIZE` (`core:src/httpserver.h:82`).
pub const MAX_BODY_SIZE: usize = 32 * 1024 * 1024;

/// Which program a test starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binary {
    /// The product: `rbw-edge`.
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
/// no idle timeout and the `http` and `rpc` debug lines on. [`Edge::configure`] binds the addresses of
/// `binds` as the launcher does and hands the sockets over.
pub fn config() -> EdgeConfig {
    EdgeConfig {
        chain: Chain::Regtest,
        client_name: "Test Core".into(),
        binds: vec!["127.0.0.1:0".parse().unwrap()],
        allow: Vec::new(),
        auth: Vec::new(),
        gui: None,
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
        util: false,
        wallets: false,
        log: ["http", "rpc"]
            .into_iter()
            .map(|name| LogCategory {
                name: name.into(),
                level: LogLevel::Debug,
            })
            .collect(),
        log_path: PathBuf::from("/nonexistent/regtest/debug.log"),
        log_ips: false,
        mock_time: None,
        add_nodes: Vec::new(),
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
    /// What the edge says, but for its `log_sync`.
    said: Receiver<Result<Message, RecvError>>,
    /// Whether `log_sync` is answered at once, as the launcher does ([`Self::keep_log_sync`]).
    answers: Arc<AtomicBool>,
    log: Arc<Mutex<Vec<Vec<u8>>>>,
    log_thread: Option<JoinHandle<()>>,
    /// The listening sockets the test bound and handed over, as the launcher does: its own copies, kept for as
    /// long as the edge runs (`spec/01-transport.md` TR-001).
    pub held: Vec<TcpListener>,
    /// A `node_serving` that [`Self::wait_warmup_ended`] read before the `warmup_ended`: the probe can find the node
    /// before the answer to `warmup_finished` is sent, and [`Self::wait_node_serving`] takes it from here.
    node_serving: bool,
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
        let mut reader = MessageReader::new(launcher.try_clone().unwrap(), CHILD_FRAME_LIMIT);
        let answering = launcher.try_clone().unwrap();
        let answers = Arc::new(AtomicBool::new(true));
        let (say, said) = mpsc::channel();
        {
            let answers = Arc::clone(&answers);
            thread::spawn(move || {
                loop {
                    let message = reader.read_message(None);
                    if let Ok(Message::LogSync { seq }) = message
                        && answers.load(Ordering::SeqCst)
                    {
                        // An edge that is gone needs no answer.
                        let _ = write_message(&answering, &Message::LogSynced { seq });
                        continue;
                    }
                    let last = message.is_err();
                    if say.send(message).is_err() || last {
                        return;
                    }
                }
            });
        }
        Self {
            child: Some(child),
            launcher: Some(launcher),
            said,
            answers,
            log,
            log_thread: Some(log_thread),
            held: Vec::new(),
            node_serving: false,
        }
    }

    /// Starts the program, exchanges the hellos and sends the configuration as it is: no `listener`
    /// follows. The test sends what the edge reads next.
    pub fn configure_only(binary: Binary, config: EdgeConfig) -> Self {
        let mut edge = Self::spawn(binary);
        edge.send(&Message::Hello(Hello::new(Role::Launcher, BUILD_IDENTITY)));
        match edge.recv() {
            Ok(Message::Hello(hello)) => hello.check(Role::Edge, BUILD_IDENTITY).unwrap(),
            other => panic!("no hello from the edge: {other:?}\n{}", edge.log_text()),
        }
        edge.send(&Message::EdgeConfig(Box::new(config)));
        edge
    }

    /// Starts the program, exchanges the hellos and sends the configuration, as the launcher does: each
    /// address of `binds` is bound here, those that cannot be bound are left out, `binds` is what was
    /// bound, and a `listener` follows the configuration for each, with the socket. The answer is still
    /// to be read.
    pub fn configure(binary: Binary, mut config: EdgeConfig) -> Self {
        let held: Vec<TcpListener> = config
            .binds
            .iter()
            .filter_map(|addr| TcpListener::bind(addr).ok())
            .collect();
        config.binds = held.iter().map(|l| l.local_addr().unwrap()).collect();
        let mut edge = Self::configure_only(binary, config);
        for listener in &held {
            edge.send_listener(listener.local_addr().unwrap(), listener);
        }
        edge.held = held;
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

    /// Reads the edge's next control message, which must be `node_serving`
    /// (`spec/07-launcher.md` LA-067), after any `warmup_ended` answer to a `warmup_finished` it was sent.
    pub fn wait_node_serving(&mut self) {
        if std::mem::take(&mut self.node_serving) {
            return;
        }
        loop {
            match self.recv() {
                Ok(Message::NodeServing) => return,
                Ok(Message::WarmupEnded) => {}
                other => panic!("no node_serving: {other:?}\n{}", self.log_text()),
            }
        }
    }

    /// Reads the edge's next control message, which must be `warmup_ended`: its answer to `warmup_finished`.
    pub fn wait_warmup_ended(&mut self) {
        loop {
            match self.recv() {
                Ok(Message::WarmupEnded) => return,
                Ok(Message::NodeServing) => self.node_serving = true,
                other => panic!("no warmup_ended: {other:?}\n{}", self.log_text()),
            }
        }
    }

    /// Sends a control message as the launcher.
    pub fn send(&self, message: &Message) {
        write_message(self.launcher.as_ref().unwrap(), message).unwrap();
    }

    /// Hands the edge a listening socket for `addr`, as the launcher, which keeps its copy.
    pub fn send_listener(&self, addr: SocketAddr, listener: &TcpListener) {
        write_listener(self.launcher.as_ref().unwrap(), addr, listener.as_fd()).unwrap();
    }

    /// Hands the edge its end of a socket pair to `peer`, as the launcher.
    pub fn send_link(&self, peer: Role, link: UnixStream) {
        write_worker_link(self.launcher.as_ref().unwrap(), peer, link).unwrap();
    }

    /// Reads the edge's next control message.
    pub fn recv(&mut self) -> Result<Message, RecvError> {
        match self.said.recv_timeout(PATIENCE) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) => Err(RecvError::TimedOut),
            Err(RecvTimeoutError::Disconnected) => Err(RecvError::Closed),
        }
    }

    /// From here on [`Self::recv`] gives the edge's `log_sync` too, and the test answers it.
    pub fn keep_log_sync(&self) {
        self.answers.store(false, Ordering::SeqCst);
    }

    /// The number of a `log_sync` that comes in the time, after [`Self::keep_log_sync`]. Another message is an error.
    pub fn log_sync_within(&mut self, time: Duration) -> Result<Option<u64>, String> {
        match self.said.recv_timeout(time) {
            Ok(Ok(Message::LogSync { seq })) => Ok(Some(seq)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            other => Err(format!("{other:?}")),
        }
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

/// The cookie's password in [`rpc_config`]: 64 hex characters, as Core's
/// (`core:src/rpc/request.cpp:109-112`).
pub const COOKIE: &str = "5ca1ab1e0ddba11c0ffee5eedf00dfacade0fbadc0de5a1ad0b0e5feed5c0de5";

/// The hash of [`COOKIE`] with the salt `50` sixteen times, as `core:share/rpcauth/rpcauth.py:20-22` computes it.
const COOKIE_HASH: &str = "25c470b1eca667494f0fd2d96ffa046b8944ce7f7a2a33088e3e473937f2d213";

/// The first `rpcauth` line of Core's own tests with its password: user (`rt`), salt, hash and password. It is in a file
/// of `rbw-edge-core`'s tests, which says where it is from.
pub static RT: LazyLock<(&str, &str, &str, &str)> = LazyLock::new(|| {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../rbw-edge-core/tests/data/rpcauth.txt"
    );
    let lines: &str = std::fs::read_to_string(file).unwrap().leak();
    let read = |line: &'static str| {
        let (entry, password) = line.split_once(' ')?;
        let (user, entry) = entry.split_once(':')?;
        let (salt, hash) = entry.split_once('$')?;
        Some((user, salt, hash, password))
    };
    let first = lines.lines().find(|line| !line.starts_with('#'));
    first.and_then(read).unwrap()
});

/// An `-rpcauth` entry as the launcher sends it.
pub fn auth_entry(user: &str, salt: &str, hash: &str) -> AuthEntry {
    AuthEntry {
        user: Secret::new(user),
        salt: Secret::new(salt),
        hash: Secret::new(hash),
    }
}

/// [`config`] with credentials: the cookie [`COOKIE`] and the user [`RT`].
pub fn rpc_config() -> EdgeConfig {
    let mut config = config();
    config.auth = vec![
        auth_entry("__cookie__", &"50".repeat(16), COOKIE_HASH),
        auth_entry(RT.0, RT.1, RT.2),
    ];
    config
}

/// The value of an `Authorization` header for a user and a password.
pub fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        encode_base64(format!("{user}:{password}").as_bytes())
    )
}

/// [`basic`] for the cookie of [`rpc_config`].
pub fn cookie_auth() -> String {
    basic("__cookie__", COOKIE)
}

/// A POST as Python's `http.client` sends it for Core's tests and for the probe that recorded the
/// 32.1 binary (`conformance/probes/core-32.1/probe.py`, `raw`): HTTP/1.1, no `Connection` header.
pub fn post(path: &str, authorization: Option<&str>, body: impl AsRef<[u8]>) -> Vec<u8> {
    request("POST", path, authorization, body)
}

/// [`post`] with another HTTP method.
pub fn request(
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: impl AsRef<[u8]>,
) -> Vec<u8> {
    let body = body.as_ref();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: identity\r\n\
         Content-Length: {}\r\nContent-Type: application/json\r\n",
        body.len()
    );
    if let Some(authorization) = authorization {
        request.push_str(&format!("Authorization: {authorization}\r\n"));
    }
    request.push_str("\r\n");
    [request.as_bytes(), body].concat()
}

/// The JSON-RPC request the probe sent (`probe.py`, `req`): Python's `json.dumps` of the object.
pub fn probe_req(method: &str, params: &str, id: Option<u32>, jsonrpc: Option<&str>) -> String {
    let mut text = format!(r#"{{"method": "{method}", "params": {params}"#);
    if let Some(id) = id {
        text.push_str(&format!(r#", "id": {id}"#));
    }
    if let Some(jsonrpc) = jsonrpc {
        text.push_str(&format!(r#", "jsonrpc": "{jsonrpc}""#));
    }
    text.push('}');
    text
}

/// A reply's body as JSON.
#[track_caller]
pub fn json(reply: &ReceivedReply) -> Value {
    Value::read(&reply.body)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {:?}", String::from_utf8_lossy(&reply.body)))
}

/// Asserts that a reply is the one the 32.1 release binary gave: the exchange `name` under `section`
/// of `conformance/probes/core-32.1/results/results.json`. The status and the body must be equal,
/// and the headers as a set: the recorder lowered their names and lost their order. `Date` is
/// compared by presence. A body in which the recorder masked key-shaped text (`<KEY>`) is compared
/// by what stands before and after the mask and by the recorded `Content-Length`.
#[track_caller]
pub fn assert_recorded(section: &str, name: &str, reply: &ReceivedReply) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/probes/core-32.1/results/results.json"
    );
    let results = Value::read(std::fs::read(path).unwrap()).unwrap();
    let recorded = results.find_value(section).find_value(name);
    assert!(
        recorded.is_object(),
        "no recorded exchange {section}.{name}"
    );
    let got = format!("{name}: got {reply:?}");

    assert_eq!(
        i64::from(reply.status),
        recorded.find_value("http").get_int::<i64>().unwrap(),
        "{got}"
    );
    let headers = recorded.find_value("headers");
    let mut want: Vec<(String, String)> = headers
        .keys()
        .iter()
        .zip(headers.values())
        .map(|(name, value)| {
            let name = String::from_utf8(name.clone()).unwrap();
            let value = if name == "date" {
                ""
            } else {
                value.get_str().unwrap()
            };
            (name, value.to_owned())
        })
        .collect();
    let mut have: Vec<(String, String)> = reply
        .headers
        .iter()
        .map(|(name, value)| {
            let name = String::from_utf8_lossy(name).to_ascii_lowercase();
            let value = if name == "date" {
                ""
            } else {
                std::str::from_utf8(value).unwrap()
            };
            (name, value.to_owned())
        })
        .collect();
    want.sort();
    have.sort();
    assert_eq!(have, want, "{got}");

    let body = recorded.find_value("body").get_str().unwrap();
    let ours = String::from_utf8_lossy(&reply.body);
    match body.split_once("<KEY>") {
        None => assert_eq!(ours, body, "{got}"),
        Some((before, after)) => {
            assert!(ours.starts_with(before) && ours.ends_with(after), "{got}");
            let length = headers.find_value("content-length").get_str().unwrap();
            assert_eq!(ours.len().to_string(), length, "{got}");
        }
    }
}

/// The regtest genesis block (`core:test/functional/interface_rpc.py:122`).
pub const GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

/// The node link of the example `rbw-edge-test-handlers` (its `TEST_LINK_LIMITS`): what a test of
/// that binary can count on.
pub mod test_link {
    use std::time::Duration;

    /// Calls in flight.
    pub const INFLIGHT: usize = 2;
    /// How long the node's 503 is waited out.
    pub const ADMIT_DEADLINE: Duration = Duration::from_secs(2);
    /// Idle connections kept.
    pub const POOL_MAX: u64 = 2;
    /// After how long an idle connection is closed.
    pub const IDLE_RETIRE: Duration = Duration::from_secs(3);
    /// How long a reply is waited for.
    pub const REPLY_TIMEOUT: Duration = Duration::from_secs(2);
    /// The largest reply body.
    pub const REPLY_MAX: usize = 64 * 1024;
}

/// A fake node scripted as a small regtest node: it reports its chain (which is what the edge's
/// probe asks), a block count of 106 as in the 32.1 recordings, the genesis hash at height 0 and
/// Core's error for any other height.
pub fn script_regtest(fake: &FakeNode) {
    fake.on(
        "getblockchaininfo",
        Answer::result(format!(
            "{{\"bestblockhash\":\"{GENESIS}\",\"blocks\":106,\"chain\":\"regtest\"}}"
        )),
    );
    fake.on("getblockcount", Answer::result("106"));
    fake.on_call("getblockhash", |call| {
        if call.params == b"[0]" {
            Answer::result(format!("\"{GENESIS}\""))
        } else {
            Answer::error(-8, "Block height out of range")
        }
    });
}

/// [`rpc_config`] with the unix socket at `socket` as the node link.
pub fn node_config(socket: &Path) -> EdgeConfig {
    let mut config = rpc_config();
    config.node = NodeLink::Unix {
        path: socket.to_owned(),
    };
    config
}

/// A fake node on a unix socket of its own, and the directory the socket is in.
pub struct Node {
    /// The fake.
    pub fake: FakeNode,
    dir: TempDir,
}

impl Node {
    /// A fake node on a unix socket in a short directory of its own, scripted by
    /// [`script_regtest`].
    pub fn regtest() -> Self {
        let dir = TempDir::short().unwrap();
        let fake = FakeNode::unix(dir.join("rpc.sock")).unwrap();
        script_regtest(&fake);
        Self { fake, dir }
    }

    /// The path of the node's socket.
    pub fn socket(&self) -> PathBuf {
        self.dir.join("rpc.sock")
    }

    /// [`node_config`] for this node's socket.
    pub fn config(&self) -> EdgeConfig {
        node_config(&self.socket())
    }

    /// Starts an edge on this node and waits until it reports the node as serving.
    pub fn start_edge(&self, binary: Binary) -> (Edge, SocketAddr) {
        self.start_edge_with(binary, self.config())
    }

    /// [`Self::start_edge`] with a configuration made from [`Self::config`].
    pub fn start_edge_with(&self, binary: Binary, config: EdgeConfig) -> (Edge, SocketAddr) {
        let (mut edge, addr) = Edge::start_one(binary, config);
        edge.wait_node_serving();
        (edge, addr)
    }
}

/// Posts a JSON-RPC body to `/` with the cookie of [`rpc_config`], on a connection of its own.
pub fn rpc(addr: SocketAddr, body: impl AsRef<[u8]>) -> ReceivedReply {
    Http::connect(addr).request(post("/", Some(&cookie_auth()), body))
}

/// The JSON-RPC bodies the fake received for `method`, in order.
pub fn node_bodies(fake: &FakeNode, method: &str) -> Vec<String> {
    fake.requests()
        .into_iter()
        .filter(|request| request.method.as_deref() == Some(method))
        .map(|request| String::from_utf8(request.body).unwrap())
        .collect()
}

/// The `params` the fake received for `method`, in order, as sent.
pub fn node_params(fake: &FakeNode, method: &str) -> Vec<String> {
    fake.requests()
        .into_iter()
        .filter(|request| request.method.as_deref() == Some(method))
        .map(|request| String::from_utf8(request.params.unwrap_or_default()).unwrap())
        .collect()
}
