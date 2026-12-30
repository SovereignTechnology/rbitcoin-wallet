//! The spawn tests of the launcher with its RPC front, shared by the product's tests
//! (`crates/rbw-launcher/tests/edge.rs`) and the conformance build's
//! (`crates/rbw-launcher-conformance/tests/edge.rs`): the build's real launcher, its edge and the fake
//! `rbitcoin-node` of `rbw-testkit` (step S14 of `docs/m0-plan.md`; `spec/07-launcher.md` section 3.7,
//! section 8, section 10b, LA-008 to LA-011, LA-067, LA-209 to LA-217).
//!
//! The edge is an example of the testing package, the `main` of `rbw-edge` or of
//! `rbw-edge-conformance` built there, so that `cargo test -p <package>` has it in a fresh checkout;
//! the tests name it with `-rbwedgebin`, but for the one that installs it beside the launcher. `rbw-util` and
//! `rbw-chain` are built and named in the same way, as examples and with `-rbwutilbin` and `-rbwchainbin` (steps
//! S18 and S21). What
//! the build under test does differently is in `crate::build`, one constant per row of
//! `conformance/conformance-mode.toml` that a start can show: the cases check each row's effect in the
//! conformance build and that the product shows none (LA-140, LA-141). Every test runs in directories
//! of its own, on a port the kernel just handed out, and kills every launcher, edge and node it
//! started, by the pid it recorded, however it ends. Where a test mirrors what Bitcoin Core's
//! functional tests assert, the comment names the file and line in the v32.1 tree. The tests hold for
//! root, the user in the gate's VM. A test that fails prints the launcher's stderr, `debug.log`, the
//! node's files and which processes are still alive.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rbw_coreutil::encode_base64;
use rbw_http::{ReplyParser, ReplyProgress};
use rbw_ipc::{BUILD_IDENTITY, Hello, HelloMismatch, Message, Role};
use rbw_testkit::{
    Answer, NodeScript, PINNED_NODE_VERSION, STARTED_FILE_NAME, STOPPED_FILE_NAME, TempDir,
    fake_node_binary, install_fake_node,
};
use rustix::fs::{FlockOperation, fcntl_lock};
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::process::{Pid, Signal, kill_process};

use rbw_launcher_core::CHILD_ENVIRONMENT;

use crate::build::{
    BAD_PROFILE, BANNER, CHAIN_EXAMPLE, CONNECT_0_REFUSED, COPIES_NODE_LOG, EDGE_EXAMPLE,
    EDGE_NAME, ENV_PROBE_EXAMPLE, LAUNCHER, MAINNET_REFUSED, NODE_CONF_EXTRA, NODE_ENVIRONMENT,
    PROFILE, UTIL_EXAMPLE, WALLET_EXAMPLE,
};

const CLIENT: &str = "rbitcoin-wallet";
const PATIENCE: Duration = Duration::from_secs(120);
const HTTP_SERVER_ERROR: &str = "Error: Unable to start HTTP server. See debug log for details.\n";
/// The node's orderly stop on the launcher's SIGTERM, as the fake notes it (LA-069).
const NODE_STOPPED: &str = "reason signal 15\nexit 0\n";
/// `core:test/functional/rpc_users.py:42-43`: an `-rpcauth` line made by `share/rpcauth/rpcauth.py`.
const RT_PASSWORD: &str = "cA773lm788buwYe4g4WT+05pKyNruVKjQ25x3n0DQcM=";
const RT_SALT: &str = "93648e835a54c573682c2eb19f882535";
const RT_HASH: &str = "7681e9c5b74bdd85e78166031d2058e1069b3ed7ed967c93fc63abba06f31144";

/// An example of this package, beside the test binaries.
fn example(name: &str) -> PathBuf {
    let test = std::env::current_exe().unwrap();
    let examples = test.parent().unwrap().parent().unwrap().join("examples");
    let binary = examples.join(name);
    assert!(
        binary.is_file(),
        "the example `{name}` is not at {}; build it with `--example {name}`",
        binary.display()
    );
    binary
}

fn edge_bin() -> PathBuf {
    example(EDGE_EXAMPLE)
}

fn util_bin() -> PathBuf {
    example(UTIL_EXAMPLE)
}

fn chain_bin() -> PathBuf {
    example(CHAIN_EXAMPLE)
}

/// The stand-in for `rbw-walletd`.
fn wallet_bin() -> PathBuf {
    example(WALLET_EXAMPLE)
}

/// A child that is neither the edge nor the node.
#[derive(Debug, Clone, Copy)]
struct Helper {
    /// Its name in logs and errors, and its file's beside the launcher.
    name: &'static str,
    /// The option that names its binary.
    option: &'static str,
    /// The example of this package that is its `main`.
    example: &'static str,
}

const CHAIN: Helper = Helper {
    name: "rbw-chain",
    option: "-rbwchainbin",
    example: CHAIN_EXAMPLE,
};

const UTIL: Helper = Helper {
    name: "rbw-util",
    option: "-rbwutilbin",
    example: UTIL_EXAMPLE,
};

impl Helper {
    /// Its pid in the log of a start.
    fn pid(self, log: &str) -> i32 {
        log.split(&format!("Started {} (pid ", self.name))
            .nth(1)
            .and_then(|rest| rest.split([',', ')']).next())
            .and_then(|pid| pid.parse().ok())
            .unwrap_or_else(|| panic!("no pid of {} in\n{log}", self.name))
    }

    /// Whether `pid` is still the one that was started with this command line, its program alone.
    fn is(self, pid: i32) -> bool {
        is_process_of(pid, format!("/{}\0", self.example).as_bytes())
    }
}

fn read(path: &Path) -> String {
    String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A TCP port nothing listens on, for a listener the launcher is to test-bind a moment later.
fn free_port() -> u16 {
    rbw_testkit::free_port().unwrap()
}

/// Whether `pid` is still the process whose command line holds `marker`.
fn is_process_of(pid: i32, marker: &[u8]) -> bool {
    fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmdline| contains(&cmdline, marker))
}

/// Whether `pid` is still an edge: it is started with no argument, so its command line ends with its
/// program, the example `.../rbw-launcher-edge` or `.../rbw-launcher-conformance-edge`, or the build's
/// edge beside the launcher, [`EDGE_NAME`].
fn is_edge(pid: i32) -> bool {
    is_process_of(pid, b"edge\0") || is_process_of(pid, format!("/{EDGE_NAME}\0").as_bytes())
}

/// The names of the variables in the environment of a child, from the launcher's own account of what it
/// passed (LA-062): the names in its `Started` line. `name` is what the launcher prints (`rbw-edge`,
/// `rbw-chain`, `rbw-util`, `rbw-walletd`, `rbitcoin-node`). A child is not dumpable once it is confined, so its
/// `/proc/<pid>/environ` cannot be read from outside: what a child really starts with is read from inside it, by
/// the example [`ENV_PROBE_EXAMPLE`] (`every_child_starts_with_the_constant_environment_alone`).
fn started_environment(lines: &[&str], name: &str) -> Vec<String> {
    let prefix = format!("Started {name} (pid ");
    let line = lines
        .iter()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no line starting {prefix:?} in\n{}", lines.join("\n")));
    let start = line
        .find("environment: ")
        .map(|at| at + "environment: ".len())
        .unwrap_or_else(|| panic!("no environment in {line:?}"));
    let rest = &line[start..];
    let end = rest
        .find(')')
        .unwrap_or_else(|| panic!("unterminated environment in {line:?}"));
    rest[..end]
        .split(", ")
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// What the node's environment holds, sorted: `PATH` and this build's variables (LA-062, section 8).
fn node_environment() -> Vec<&'static str> {
    let mut names = [&["PATH"][..], NODE_ENVIRONMENT].concat();
    names.sort_unstable();
    names
}

/// The conformance build's profile file beside the launcher (decision D8); the product ignores it.
const PROFILE_FILE: &str = "rbw-conformance-client-name";

/// The log lines without their timestamps.
fn messages(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.split_once("Z ").map_or(line, |(_, message)| message))
        .collect()
}

/// One HTTP exchange on a fresh connection: the status and the body.
fn exchange(mut stream: TcpStream, request: &[u8]) -> (u16, String) {
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream.write_all(request).unwrap();
    let mut parser = ReplyParser::new(1 << 24, false);
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            let reply = parser.finish().unwrap();
            return (
                reply.status,
                String::from_utf8_lossy(&reply.body).into_owned(),
            );
        }
        if let ReplyProgress::Complete { reply, .. } = parser.feed(&buf[..n]).unwrap() {
            return (
                reply.status,
                String::from_utf8_lossy(&reply.body).into_owned(),
            );
        }
    }
}

/// A JSON-RPC call with Basic authentication, as `core:test/functional/test_framework/authproxy.py`
/// makes it.
fn post(port: u16, credentials: Option<(&str, &str)>, body: &str) -> (u16, String) {
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let auth = credentials.map_or_else(String::new, |(user, password)| {
        let token = encode_base64(format!("{user}:{password}").as_bytes());
        format!("Authorization: Basic {token}\r\n")
    });
    let request = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    exchange(stream, request.as_bytes())
}

fn call(port: u16, credentials: (&str, &str), method: &str) -> (u16, String) {
    let body = format!(r#"{{"method":"{method}","params":[],"id":1}}"#);
    post(port, Some(credentials), &body)
}

/// The cookie as Core's framework reads it (`core:test/functional/test_framework/util.py:604-626`):
/// `<datadir>/<chain>/.cookie`, split at the colon.
fn cookie(net: &Path) -> (String, String) {
    let content = read(&net.join(".cookie"));
    let (user, password) = content.split_once(':').unwrap();
    (user.to_owned(), password.to_owned())
}

/// What a finished launcher left behind.
#[derive(Debug)]
struct Run {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    /// A requested shutdown that completed: what Core's framework asserts of every node it stops
    /// (`core:test/functional/test_framework/test_node.py:516-545`).
    #[track_caller]
    fn stopped_cleanly(&self) {
        assert_eq!(
            (self.status, self.stderr.as_str(), self.stdout.as_str()),
            (Some(0), "", ""),
            "{self:?}"
        );
    }

    /// An init error, or a failure while running (LA-008, LA-011).
    #[track_caller]
    fn failed_with(&self, stderr: &str) {
        assert_eq!(
            (self.status, self.stderr.as_str(), self.stdout.as_str()),
            (Some(1), stderr, ""),
            "{self:?}"
        );
    }
}

/// Core's `get_bind_addrs` (`core:test/functional/test_framework/netutil.py:36-58`, `:97-107`), which
/// `rpc_bind.py` asks of the process it started as `bitcoind`: the TCP addresses that process `pid`
/// listens on, from the socket inodes among its descriptors and the LISTEN rows of `/proc/net/tcp` and
/// `/proc/net/tcp6`, each address in Core's hex text and with its port.
fn listening_addrs(pid: u32) -> BTreeSet<(String, u16)> {
    let mut inodes = BTreeSet::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd")).unwrap() {
        let Ok(target) = fs::read_link(entry.unwrap().path()) else {
            continue;
        };
        let target = target.to_string_lossy();
        if let Some(inode) = target
            .strip_prefix("socket:[")
            .and_then(|rest| rest.strip_suffix(']'))
        {
            inodes.insert(inode.to_owned());
        }
    }
    let mut listening = BTreeSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = fs::read_to_string(table) else {
            continue;
        };
        for row in content.lines().skip(1) {
            let fields: Vec<&str> = row.split_whitespace().collect();
            // local_address, state, inode; 0A is LISTEN.
            if fields.len() > 9 && fields[3] == "0A" && inodes.contains(fields[9]) {
                let (host, port) = fields[1].split_once(':').unwrap();
                // Each group of four bytes read in the machine's byte order, as Core's struct.unpack('=I').
                let host: String = host
                    .as_bytes()
                    .chunks(8)
                    .map(|chunk| {
                        let word =
                            u32::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
                        format!("{:08x}", u32::from_ne_bytes(word.to_be_bytes()))
                    })
                    .collect();
                listening.insert((host, u16::from_str_radix(port, 16).unwrap()));
            }
        }
    }
    listening
}

/// A started launcher. When the test ends, however it ends, the launcher, its edge and its node are
/// killed by the pids this test recorded, if they are still those processes.
struct Running {
    child: Child,
    net: PathBuf,
    out: PathBuf,
    err: PathBuf,
    /// The RPC port it was given.
    port: u16,
    logged_before: usize,
    /// The pids of its edge and node once they are known.
    edge: Cell<Option<i32>>,
    node: Cell<Option<i32>>,
}

impl Running {
    fn node_dir(&self) -> PathBuf {
        self.net.join("rbitcoin")
    }

    fn conf(&self) -> PathBuf {
        self.net.join("rbw-node.conf")
    }

    fn log(&self) -> String {
        let log = fs::read(self.net.join("debug.log")).unwrap_or_default();
        String::from_utf8_lossy(log.get(self.logged_before..).unwrap_or_default()).into_owned()
    }

    fn edge_alive(&self) -> bool {
        self.edge.get().is_some_and(is_edge)
    }

    fn node_alive(&self) -> bool {
        let conf = self.conf();
        self.node
            .get()
            .is_some_and(|pid| is_process_of(pid, conf.as_os_str().as_encoded_bytes()))
    }

    /// Everything there is to know when something did not happen.
    fn report(&mut self) -> String {
        let node_dir = self.node_dir();
        format!(
            "launcher: {:?}, edge alive: {}, node alive: {}\n--- stderr\n{}--- stdout\n{}--- debug.log\n{}--- node.log\n{}--- {STARTED_FILE_NAME}\n{}--- {STOPPED_FILE_NAME}\n{}",
            self.child.try_wait(),
            self.edge_alive(),
            self.node_alive(),
            read(&self.err),
            read(&self.out),
            self.log(),
            read(&node_dir.join("node.log")),
            read(&node_dir.join(STARTED_FILE_NAME)),
            read(&node_dir.join(STOPPED_FILE_NAME)),
        )
    }

    /// Notes the pids of the edge and the node as soon as they are known.
    fn note_pids(&self) {
        if self.edge.get().is_none() {
            let log = self.log();
            let pid = log
                .split("Started rbw-edge (pid ")
                .nth(1)
                .and_then(|rest| rest.split([',', ')']).next())
                .and_then(|pid| pid.parse().ok());
            self.edge.set(pid);
        }
        if self.node.get().is_none() {
            let started = read(&self.node_dir().join(STARTED_FILE_NAME));
            let pid = started
                .lines()
                .next()
                .and_then(|line| line.strip_prefix("pid "))
                .and_then(|pid| pid.parse().ok());
            self.node.set(pid);
        }
    }

    /// Polls for `probe` to give a value while the launcher runs.
    #[track_caller]
    fn wait_for<T>(&mut self, what: &str, mut probe: impl FnMut(&Self) -> Option<T>) -> T {
        let deadline = Instant::now() + PATIENCE;
        loop {
            self.note_pids();
            if let Some(value) = probe(self) {
                return value;
            }
            let exited = self.child.try_wait().unwrap();
            if exited.is_some() || Instant::now() >= deadline {
                panic!("waiting for {what}: exited {exited:?}\n{}", self.report());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits until the launcher's start is done (`core:test/functional/rpc_users.py:127`).
    #[track_caller]
    fn wait_ready(&mut self) {
        self.wait_for("the start to be done", |run| {
            run.log()
                .contains("init message: Done loading\n")
                .then_some(())
        });
        self.note_pids();
    }

    /// Waits until the edge has reported that the node serves (LA-067).
    #[track_caller]
    fn wait_serving(&mut self) {
        self.wait_for("node_serving", |run| {
            run.log()
                .contains("The edge reports that the node serves\n")
                .then_some(())
        });
    }

    fn signal(&self, signal: Signal) {
        kill_process(Pid::from_child(&self.child), signal).unwrap();
    }

    /// Waits for the process that was started to end by itself, whatever it leaves behind.
    #[track_caller]
    fn wait_end(&mut self) -> Run {
        let deadline = Instant::now() + PATIENCE;
        let status = loop {
            self.note_pids();
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                panic!("the launcher did not exit\n{}", self.report());
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        Run {
            status: status.code(),
            stdout: read(&self.out),
            stderr: read(&self.err),
        }
    }

    /// Waits for the launcher to end by itself, and checks that its children are gone.
    #[track_caller]
    fn wait_exit(&mut self) -> Run {
        let run = self.wait_end();
        // No thread and no child outlives the launcher's shutdown.
        assert!(
            !self.edge_alive() && !self.node_alive(),
            "a child outlived the launcher\n{}",
            self.report()
        );
        run
    }

    /// SIGTERM, and the wait for the end.
    #[track_caller]
    fn stop(&mut self) -> Run {
        self.signal(Signal::TERM);
        self.wait_exit()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for (pid, alive) in [
            (self.edge.get(), self.edge_alive()),
            (self.node.get(), self.node_alive()),
        ] {
            if let (Some(pid), true) = (pid, alive) {
                let _ = kill_process(Pid::from_raw(pid).unwrap(), Signal::KILL);
            }
        }
    }
}

/// The directories of one test, removed when the test ends.
struct Sandbox {
    /// Data, with a short path under `/tmp`: the node's unix socket lives in it.
    tmp: TempDir,
    /// What is executed, under the target directory.
    exec: PathBuf,
    starts: Cell<u32>,
    /// The launcher's environment beside `HOME`: none but where a test plants some.
    environment: Vec<(String, String)>,
}

impl Sandbox {
    /// A sandbox with the fake node installed as the release the launcher supports, answering
    /// `getblockcount` and `uptime` with canned results.
    fn new(name: &str) -> Self {
        let exec = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rbw-s14-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&exec);
        fs::create_dir_all(exec.join("bin")).unwrap();
        let sandbox = Sandbox {
            tmp: TempDir::short().unwrap(),
            exec: fs::canonicalize(&exec).unwrap(),
            starts: Cell::new(0),
            environment: Vec::new(),
        };
        fs::create_dir(sandbox.tmp.join("data")).unwrap();
        fs::create_dir(sandbox.tmp.join("home")).unwrap();
        install_fake_node(
            &fake_node_binary!().unwrap(),
            &sandbox.exec.join("bin"),
            Some(PINNED_NODE_VERSION),
        )
        .unwrap();
        NodeScript::default()
            .on("getblockcount", Answer::result("7"))
            .on("uptime", Answer::result("3"))
            .write_to(&sandbox.node_dir())
            .unwrap();
        // The node's script made the chain's directory, which a first start never finds there: Core's
        // InitConfig, and the launcher's, make `wallets` only with a new chain directory
        // (core:src/common/init.cpp:60-63). So what a first start makes is made here.
        fs::create_dir(sandbox.net().join("wallets")).unwrap();
        sandbox
    }

    fn data(&self) -> PathBuf {
        self.tmp.join("data")
    }

    fn net(&self) -> PathBuf {
        self.tmp.join("data/regtest")
    }

    fn node_dir(&self) -> PathBuf {
        self.net().join("rbitcoin")
    }

    fn node_bin(&self) -> PathBuf {
        self.exec.join("bin/rbitcoin-node")
    }

    /// An executable shell script in the sandbox, written by a child process (a file this process had
    /// open for writing could be held by another test's fork, and executing it would fail).
    fn script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.exec.join(name);
        let mut writer = Command::new("sh")
            .args(["-c", "cat > \"$0\" && chmod 755 \"$0\""])
            .arg(&path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = writer.stdin.take().unwrap();
        input
            .write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
            .unwrap();
        drop(input);
        assert!(writer.wait().unwrap().success(), "writing {name}");
        path
    }

    /// The arguments of every start: this sandbox's data directory, regtest, the log in `debug.log`
    /// only as under Core's framework, the node and the edge, `port` for RPC, and no P2P listener: the
    /// launcher would test-bind regtest's default port, which all tests share (LA-072).
    fn arguments(&self, port: u16, more: &[&str]) -> Vec<String> {
        let mut all = self.listening(port, &["-listen=0"]);
        all.extend(more.iter().map(|arg| (*arg).to_owned()));
        all
    }

    /// [`Self::arguments`] without `-listen=0`: for a test that says itself where the node listens.
    fn listening(&self, port: u16, more: &[&str]) -> Vec<String> {
        let mut all = vec![
            format!("-datadir={}", self.data().display()),
            "-regtest".to_owned(),
            "-printtoconsole=0".to_owned(),
            format!("-rbwnodebin={}", self.node_bin().display()),
            format!("-rbwedgebin={}", edge_bin().display()),
            format!("-rbwutilbin={}", util_bin().display()),
            format!("-rbwchainbin={}", chain_bin().display()),
            format!("-rbwwalletdbin={}", wallet_bin().display()),
            format!("-rpcport={port}"),
        ];
        all.extend(more.iter().map(|arg| (*arg).to_owned()));
        all
    }

    /// Starts `program` with exactly `args`, its environment empty but for `HOME` and what the test planted.
    fn spawn(&self, program: &Path, args: &[String], port: u16) -> Running {
        self.spawn_in(self.net(), program, args, port)
    }

    /// [`Self::spawn`] with another chain's data directory, `net`, for what the launcher leaves there.
    fn spawn_in(&self, net: PathBuf, program: &Path, args: &[String], port: u16) -> Running {
        let n = self.starts.get() + 1;
        self.starts.set(n);
        let (out, err) = (
            self.tmp.join(format!("launcher-{n}.out")),
            self.tmp.join(format!("launcher-{n}.err")),
        );
        let logged_before = fs::read(net.join("debug.log")).map_or(0, |log| log.len());
        let child = Command::new(program)
            .args(args)
            .env_clear()
            .env("HOME", self.tmp.join("home"))
            .envs(self.environment.iter().map(|(name, value)| (name, value)))
            .current_dir(self.tmp.path())
            .stdin(Stdio::null())
            .stdout(File::create(&out).unwrap())
            .stderr(File::create(&err).unwrap())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start {}: {e}", program.display()));
        Running {
            child,
            net,
            out,
            err,
            port,
            logged_before,
            edge: Cell::new(None),
            node: Cell::new(None),
        }
    }

    /// Starts the product on a free port.
    fn start(&self, more: &[&str]) -> Running {
        let port = free_port();
        self.spawn(Path::new(LAUNCHER), &self.arguments(port, more), port)
    }

    /// Runs the product to its end: for a start that fails.
    #[track_caller]
    fn run(&self, more: &[&str]) -> (Run, String) {
        let mut launcher = self.start(more);
        let run = launcher.wait_exit();
        (run, launcher.log())
    }

    /// Whether this sandbox's node was ever started.
    fn node_started(&self) -> bool {
        self.node_dir().join(STARTED_FILE_NAME).exists()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.exec);
    }
}

// ----------------------------------------------------------- start to stop (LA-009 to LA-011, LA-211, LA-212)

/// The whole life of the product with the cookie: what `core:test/functional/interface_rpc.py`,
/// `rpc_uptime.py` and `feature_shutdown.py` see of it, and the order of LA-010.
#[test]
fn a_start_serves_rpc_with_the_cookie_and_stop_ends_everything_in_order() {
    let sandbox = Sandbox::new("life");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    let (net, port) = (sandbox.net(), launcher.port);

    // LA-212, TR-023: the cookie in Core's place, format and mode (core:src/rpc/request.cpp:105-151;
    // core:test/functional/rpc_users.py:95-108), written as soon as the sockets are bound.
    let path = net.join(".cookie");
    let content = read(&path);
    let password = content.strip_prefix("__cookie__:").unwrap();
    assert_eq!(password.len(), 64, "{content:?}");
    assert!(
        password
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!net.join(".cookie.tmp").exists());
    let log = launcher.log();
    let lines = messages(&log);
    let at = |line: &str| {
        lines
            .iter()
            .position(|l| *l == line)
            .unwrap_or_else(|| panic!("no line {line:?} in\n{log}"))
    };
    let started = lines
        .iter()
        .position(|l| l.starts_with("Started rbw-edge (pid "))
        .unwrap();
    let up = lines
        .iter()
        .position(|l| l.starts_with("rbitcoin-node is up: "))
        .unwrap();
    let generated = at(&format!(
        "Generated RPC authentication cookie {}",
        path.display()
    ));
    let perms = at("Permissions used for cookie: rw-------");
    let using = at("Using random cookie authentication.");
    let done = at("init message: Done loading");
    let started_at = |name: &str| {
        let start = format!("Started {name} (pid ");
        lines.iter().position(|l| l.starts_with(&start)).unwrap()
    };
    // LA-212: Core's lines about the cookie and the credentials before the node is started, as Core logs them
    // right after its bind (core:src/init.cpp:778-790). LA-218: the node is up before rbw-chain starts, that
    // before rbw-util, and that before the edge.
    let (chain_started, util_started) = (started_at(CHAIN.name), started_at(UTIL.name));
    assert!(using < up, "{log}");
    assert!(up < chain_started && chain_started < util_started, "{log}");
    assert!(util_started < started, "{log}");
    let helpers = [CHAIN, UTIL].map(|helper| (helper, helper.pid(&log)));
    for (helper, pid) in helpers {
        // LA-062, SE-019: neither has an argument (Helper::is), and the launcher gave neither any environment but its
        // constant PATH, by its own account; what they really start with is checked from inside them
        // (`every_child_starts_with_the_constant_environment_alone`).
        assert!(helper.is(pid));
        assert_eq!(started_environment(&lines, helper.name), ["PATH"]);
    }
    assert!(generated < perms && perms < using && using < done, "{log}");
    // Section 8 (LA-140, LA-141): this build's rows of conformance/conformance-mode.toml that a start
    // shows, and none in the product. The banner, before the node is started.
    let banners: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| line.contains("Conformance mode"))
        .collect();
    let banner = BANNER.map(|text| format!("[warning] {text}"));
    assert_eq!(banners, banner.as_slice(), "{log}");
    if let Some(banner) = &banner {
        assert!(at(banner) < up, "{log}");
    }
    // The node's environment: PATH and this build's variables (LA-062), as the node saw it.
    let node_started = read(&sandbox.node_dir().join(STARTED_FILE_NAME));
    let environment: Vec<&str> = node_started
        .lines()
        .filter_map(|line| line.strip_prefix("env "))
        .collect();
    assert_eq!(environment, node_environment(), "{node_started}");
    // The node's conf: the reported version only where this build raises it (decision D7), and the log level only
    // where it copies the node's log (CM-024).
    let conf = read(&launcher.conf());
    let raised: Vec<&str> = conf
        .lines()
        .filter(|line| line.starts_with("rpc_client_version=") || line.starts_with("log_level="))
        .collect();
    assert_eq!(raised, NODE_CONF_EXTRA, "{conf}");
    // TR-001: the launcher binds, with Core's line, before it starts anything (core:src/httpserver.cpp:1367,
    // core:src/init.cpp:781-787), and listens on the port itself for as long as it runs, as rpc_bind.py sees it
    // (core:test/functional/rpc_bind.py:28-35): its own copy of the socket it handed the edge.
    let binding = at(&format!("Binding RPC on address 127.0.0.1 port {port}"));
    assert!(binding < up, "{log}");
    let listening = listening_addrs(launcher.child.id());
    assert!(
        listening.contains(&("7f000001".to_owned(), port)),
        "{listening:?}"
    );
    assert!(listening.iter().all(|(_, p)| *p == port), "{listening:?}");
    // The edge's own lines reach debug.log in Core's format (LA-214; core:src/httpserver.cpp:1407),
    // as soon as the launcher's next look at them.
    launcher.wait_for("the edge's line about its server", |run| {
        run.log()
            .contains("Z Starting HTTP server with ")
            .then_some(())
    });
    // CM-020: the node's own lines (the fake's are its stderr) are copied into debug.log as they are, at the
    // launcher's next look at node.log, in this build alone (decision D17).
    let listening = "\nfake rbitcoin-node: rpc listening\n";
    if COPIES_NODE_LOG {
        launcher.wait_for("the node's own line in debug.log", |run| {
            run.log().contains(listening).then_some(())
        });
    } else {
        assert!(!launcher.log().contains(listening), "{}", launcher.log());
    }

    // core:test/functional/test_framework/test_node.py:351-375: the framework's first call.
    let auth = cookie(&net);
    let auth = (auth.0.as_str(), auth.1.as_str());
    assert_eq!(auth.0, "__cookie__");
    let (status, body) = call(port, auth, "getblockcount");
    assert_eq!(
        (status, body.as_str()),
        (200, "{\"result\":7,\"error\":null,\"id\":1}\n")
    );
    // rpc_uptime.py: forwarded to the node, which answers it.
    let (status, body) = call(port, auth, "uptime");
    assert_eq!(
        (status, body.as_str()),
        (200, "{\"result\":3,\"error\":null,\"id\":1}\n")
    );
    let (status, body) = call(port, auth, "help");
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("getblockcount") && body.contains("stop"),
        "{body}"
    );
    // rpc_invalid_address_message.py:50-61: answered by rbw-util, for the chain the launcher runs.
    let (status, body) = post(
        port,
        Some(auth),
        r#"{"method":"validateaddress","params":["mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"],"id":1}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        body.starts_with(
            r#"{"result":{"isvalid":true,"address":"mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn","#
        ),
        "{body}"
    );
    let (status, body) = post(
        port,
        Some(auth),
        r#"{"jsonrpc":"2.0","method":"signmessagewithprivkey","params":{"message":"m","privkey":"no"},"id":1}"#,
    );
    assert_eq!(
        (status, body.as_str()),
        (
            200,
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-5,\"message\":\"Invalid private key\"},\"id\":1}\n"
        )
    );
    // interface_rpc.py:96-105: getrpcinfo's log path is the chain's debug.log.
    let (status, body) = call(port, auth, "getrpcinfo");
    assert_eq!(status, 200, "{body}");
    let logpath = format!("\"logpath\":\"{}\"", net.join("debug.log").display());
    assert!(body.contains(&logpath), "{body}");
    // interface_rpc.py:107-145: a batch, answered in order.
    let (status, body) = post(
        port,
        Some(auth),
        r#"[{"method":"getblockcount","id":1},{"method":"uptime","id":2}]"#,
    );
    assert_eq!(
        (status, body.as_str()),
        (
            200,
            "[{\"result\":7,\"error\":null,\"id\":1},{\"result\":3,\"error\":null,\"id\":2}]\n"
        )
    );
    // rpc_users.py:73-84: a wrong password is 401, after Core's 250 ms (core:src/httprpc.cpp:221).
    let began = Instant::now();
    let (status, _) = call(port, (auth.0, "wrong"), "getblockcount");
    assert_eq!(status, 401);
    assert!(
        began.elapsed() >= Duration::from_millis(200),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(
        post(port, None, r#"{"method":"getblockcount","id":1}"#).0,
        401
    );

    // LA-067: node_serving is logged; from then on the node counts as serving.
    launcher.wait_serving();
    assert!(launcher.edge_alive() && launcher.node_alive());
    assert!(helpers.iter().all(|(helper, pid)| helper.is(*pid)));
    // rpc_txoutproof.py: rbw-util asks rbw-chain, which asks the node. The fake does not say what chain it is of.
    let (status, body) = post(
        port,
        Some(auth),
        &format!(
            r#"{{"method":"gettxoutproof","params":[["{}"]],"id":1}}"#,
            "ab".repeat(32)
        ),
    );
    assert_eq!(
        (status, body.as_str()),
        (
            500,
            "{\"result\":null,\"error\":{\"code\":-1,\"message\":\"the node answered error -32601\"},\"id\":1}\n"
        )
    );

    // LA-009: stop is answered with the client name, then the launcher shuts down (feature_shutdown.py).
    let (status, body) = call(port, auth, "stop");
    assert_eq!(
        (status, body.as_str()),
        (
            200,
            format!("{{\"result\":\"{CLIENT} stopping\",\"error\":null,\"id\":1}}\n").as_str()
        )
    );
    launcher.wait_exit().stopped_cleanly();
    assert!(!helpers.iter().any(|(helper, pid)| helper.is(*pid)));
    // LA-010: the edge, the node, the cookie, the pid file, and Core's two lines around them.
    assert!(!path.exists(), "the cookie is deleted");
    assert!(!net.join("bitcoind.pid").exists());
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );
    let log = launcher.log();
    let lines = messages(&log);
    let shutdown = lines
        .iter()
        .position(|l| *l == "Shutdown in progress...")
        .unwrap();
    let tail: Vec<&str> = lines[shutdown..]
        .iter()
        .copied()
        .filter(|line| !line.starts_with('['))
        .collect();
    let node = launcher.node.get().unwrap();
    // CM-020: the node's last line is copied before the launcher says it has stopped.
    let copied = COPIES_NODE_LOG.then(|| "fake rbitcoin-node: stopping (signal 15)".to_owned());
    let expected: Vec<String> = [
        Some("Shutdown in progress...".to_owned()),
        Some(format!(
            "Stopping rbitcoin-node (pid {node}): SIGTERM sent, waiting for it to exit"
        )),
        copied,
        Some("rbitcoin-node stopped".to_owned()),
        Some("Shutdown done".to_owned()),
    ]
    .into_iter()
    .flatten()
    .collect();
    assert_eq!(tail, expected, "{log}");
}

/// `logging` with a category at level `info` answers as Core's (`core:src/rpc/node.cpp:235-281`): a category that
/// `-debug` turned on is active whatever its level, since Core's list reads the categories and not their levels
/// (`core:src/logging.cpp:156-159`, `:287-295`), and at `info` it writes no debug line (`:161-172`). Once with the
/// category's own level, `-debug=net -loglevel=net:info`, and once with the global one, `-loglevel=info`; `rpc` keeps
/// `debug` both times, so that the edge's line for the call shows that the lines of the call are in `debug.log`.
#[test]
fn logging_lists_a_category_at_level_info_as_active_and_it_writes_no_debug_line() {
    // The names Core's answer has as true, in its order, from a reply of all 30 categories.
    let active = |launcher: &Running| -> Vec<String> {
        let auth = cookie(&launcher.net);
        let (status, body) = call(launcher.port, (&auth.0, &auth.1), "logging");
        assert_eq!(status, 200, "{body}");
        let result = body
            .strip_prefix("{\"result\":{")
            .and_then(|rest| rest.strip_suffix("},\"error\":null,\"id\":1}\n"))
            .unwrap_or_else(|| panic!("{body}"));
        let pairs: Vec<(&str, &str)> = result
            .split(',')
            .map(|pair| pair.split_once(':').unwrap_or_else(|| panic!("{body}")))
            .collect();
        assert_eq!(pairs.len(), 30, "{body}");
        pairs
            .into_iter()
            .filter(|(_, on)| *on == "true")
            .map(|(name, _)| name.trim_matches('"').to_owned())
            .collect()
    };
    for (name, args, on) in [
        (
            "loglevel-own",
            &[
                "-debug=net",
                "-debug=http",
                "-debug=rpc",
                "-loglevel=net:info",
                "-loglevel=http:info",
            ][..],
            &["http", "net", "rpc"][..],
        ),
        (
            "loglevel-global",
            &[
                "-debug=http",
                "-debug=rpc",
                "-debug=walletdb",
                "-loglevel=info",
                "-loglevel=rpc:debug",
            ][..],
            &["http", "rpc", "walletdb"][..],
        ),
    ] {
        let sandbox = Sandbox::new(name);
        let mut all = args.to_vec();
        all.push("-logthreadnames");
        let mut launcher = sandbox.start(&all);
        launcher.wait_ready();
        assert_eq!(active(&launcher), on, "{args:?}");
        launcher.wait_for("the edge's rpc line", |run| {
            run.log()
                .contains("[rbw-edge] [rpc] ThreadRPCServer method=logging user=__cookie__")
                .then_some(())
        });
        let log = launcher.log();
        assert!(!log.contains("[rbw-edge] [http] "), "{args:?}\n{log}");
        launcher.stop().stopped_cleanly();
    }
}

/// A client that has its reply finds the edge's lines about the call in `debug.log` (LA-214), as with Core: its tests
/// read the file once, at once (`core:test/functional/test_framework/test_node.py:612-642`, `timeout=0`).
#[test]
fn the_edges_lines_are_in_the_log_before_the_reply() {
    let sandbox = Sandbox::new("lines");
    let mut launcher = sandbox.start(&["-debug=http", "-debug=rpc"]);
    launcher.wait_ready();
    let auth = cookie(&sandbox.net());
    // Without the wait it is a race that the reply seldom wins (`interface_http.py`, lab of 2026-12-21).
    for number in 1..=400 {
        let id = format!("line{number}");
        let request = format!(r#"{{"method":"getblockcount","params":[],"id":"{id}"}}"#);
        let (status, body) = post(launcher.port, Some((&auth.0, &auth.1)), &request);
        assert_eq!(status, 200, "{body}");
        let log = launcher.log();
        let answered = log.matches("HTTPResponse (status code: 200 ").count();
        assert_eq!(answered, number, "after reply {number}");
        let called = log.matches("ThreadRPCServer method=getblockcount ").count();
        assert_eq!(called, number, "after reply {number}");
    }
    launcher.stop().stopped_cleanly();
}

/// SIGTERM is the same shutdown (LA-006), and with `-debug=http -debug=rpc` the edge's debug lines
/// arrive in `debug.log` with Core's prefixes (LA-214; `core:src/httpserver.cpp:1131`,
/// `core:src/httprpc.cpp:105-110`; `core:test/functional/feature_logging.py`).
#[test]
fn sigterm_stops_edge_then_node_and_the_edges_debug_lines_are_in_cores_format() {
    let sandbox = Sandbox::new("sigterm");
    let mut launcher = sandbox.start(&["-debug=http", "-debug=rpc", "-logthreadnames"]);
    launcher.wait_ready();
    let auth = cookie(&sandbox.net());
    let (status, _) = call(launcher.port, (&auth.0, &auth.1), "getblockcount");
    assert_eq!(status, 200);
    launcher.wait_for("the edge's rpc line", |run| {
        run.log()
            .contains("[rbw-edge] [rpc] ThreadRPCServer method=getblockcount user=__cookie__")
            .then_some(())
    });
    let log = launcher.log();
    assert!(
        log.contains("[rbw-edge] [http] Received a POST request for / from 127.0.0.1:"),
        "{log}"
    );
    // The launcher's own lines name its thread as Core's init does.
    assert!(log.contains("[init] Started rbw-edge (pid "), "{log}");
    let run = launcher.stop();
    run.stopped_cleanly();
    assert!(!sandbox.net().join(".cookie").exists());
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );
    // LA-010: the edge's stop was complete, its last line logged, before the node was signalled
    // (core:src/httpserver.cpp:1449, the last line of StopHTTPServer).
    let log = launcher.log();
    let lines = messages(&log);
    let at = |prefix: &str| {
        lines
            .iter()
            .position(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("no line {prefix:?} in\n{log}"))
    };
    let shutdown = at("[init] Shutdown in progress...");
    let edge_stopped = at("[rbw-edge] [http] Stopped HTTP server");
    let node_stopping = at("[shutoff] Stopping rbitcoin-node (pid ");
    assert!(
        shutdown < edge_stopped && edge_stopped < node_stopping,
        "{log}"
    );
    // Every line the edge wrote was of the contract's form: none is logged as unexpected output.
    assert!(!log.contains("rbw-edge: unexpected output"), "{log}");
}

// ------------------------------------------------------------------------------ credentials (LA-212, LA-027)

/// `-rpcuser`/`-rpcpassword`, `-rpcauth` and `-rpcwhitelist` (`core:test/functional/rpc_users.py`,
/// `rpc_whitelist.py`), with a canary for a password: it is never in `debug.log`, on stderr, in the
/// node's conf, or on the command line or in the environment of the node or the edge (LA-027, LA-209).
#[test]
fn plain_and_hashed_credentials_authenticate_and_never_leak() {
    let sandbox = Sandbox::new("creds");
    let canary = format!("s14canary{}", std::process::id());
    let salt_canary = "s14saltcanary0123456789abcdef";
    let password = format!("-rpcpassword={canary}");
    let rt = format!("-rpcauth=rt:{RT_SALT}${RT_HASH}");
    let carol = format!("-rpcauth=carol:{salt_canary}${}", "ab".repeat(32));
    let mut launcher = sandbox.start(&[
        "-rpcuser=alice",
        &password,
        &rt,
        &carol,
        "-rpcwhitelist=rt:getblockcount,help",
    ]);
    launcher.wait_ready();
    let port = launcher.port;
    // No cookie with a password (core:src/httprpc.cpp:253).
    assert!(!sandbox.net().join(".cookie").exists());
    let log = launcher.log();
    let lines = messages(&log);
    for line in [
        "Using rpcuser/rpcpassword authentication.",
        "[warning] The use of rpcuser/rpcpassword is less secure, because credentials are configured in plain text. It is recommended that locally-run instances switch to cookie-based auth, or otherwise to use hashed rpcauth credentials. See share/rpcauth in the source directory for more information.",
        "Using rpcauth authentication.",
    ] {
        assert!(lines.contains(&line), "no {line:?} in\n{log}");
    }
    // rpc_users.py:73-84: the right password passes, a wrong one is 401.
    assert_eq!(call(port, ("rt", RT_PASSWORD), "getblockcount").0, 200);
    assert_eq!(call(port, ("rt", "wrong"), "getblockcount").0, 401);
    assert_eq!(call(port, ("alice", "wrong"), "getblockcount").0, 401);
    // rpc_whitelist.py:76-89: a method outside the user's list is 403. alice has no list, and with a
    // list given the default refuses her every method once her password is right
    // (core:src/httprpc.cpp:314, :107-111; rpc_whitelist.py:105-111): 403, not 401.
    assert_eq!(call(port, ("rt", RT_PASSWORD), "uptime").0, 403);
    assert_eq!(call(port, ("alice", &canary), "getblockcount").0, 403);

    // LA-027: nowhere but on the control channel.
    let edge = launcher.edge.get().unwrap();
    let node = launcher.node.get().unwrap();
    let secrets = [
        canary.as_bytes(),
        salt_canary.as_bytes(),
        RT_SALT.as_bytes(),
        RT_HASH.as_bytes(),
    ];
    // LA-062: what the launcher passed each child, by its own account. The node writes its own environment to its
    // start file (`a_start_serves_rpc_with_the_cookie_and_stop_ends_everything_in_order`); what the confined children
    // really start with is checked from inside them (`every_child_starts_with_the_constant_environment_alone`).
    for (name, expected) in [
        ("rbw-edge", vec!["PATH"]),
        ("rbitcoin-node", node_environment()),
    ] {
        let mut names = started_environment(&lines, name);
        names.sort_unstable();
        assert_eq!(names, expected, "{name}");
    }
    for pid in [edge, node] {
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        for secret in secrets {
            assert!(!contains(&cmdline, secret), "argv of {pid}");
        }
    }
    // The node is not confined: its environment is readable directly, and carries none of the secrets.
    let environ = fs::read(format!("/proc/{node}/environ")).unwrap();
    for secret in secrets {
        assert!(!contains(&environ, secret), "environment of {node}");
    }
    // The edge is started with no argument at all (LA-209).
    let cmdline = fs::read(format!("/proc/{edge}/cmdline")).unwrap();
    assert_eq!(cmdline.iter().filter(|&&byte| byte == 0).count(), 1);

    let run = launcher.stop();
    run.stopped_cleanly();
    let files = [
        sandbox.net().join("debug.log"),
        sandbox.net().join("rbw-node.conf"),
        sandbox.node_dir().join(STARTED_FILE_NAME),
        sandbox.node_dir().join("node.log"),
        sandbox.net().join("settings.json"),
    ];
    for file in &files {
        let content = fs::read(file).unwrap_or_default();
        for secret in secrets {
            assert!(
                !contains(&content, secret),
                "a secret is in {}",
                file.display()
            );
        }
    }
    for secret in secrets {
        assert!(!contains(run.stderr.as_bytes(), secret));
    }
}

/// LA-062, SE-019: the environment every child of the launcher really starts with is `CHILD_ENVIRONMENT` and nothing
/// else, whatever the launcher's own holds: no credential, no cookie, nothing of the operator's. A confined child is
/// not dumpable, so its `/proc/<pid>/environ` cannot be read from outside; each is started through the example
/// [`ENV_PROBE_EXAMPLE`], which notes the names of its variables, and whether each value is the constant's, from inside
/// the process before it becomes the child. No value is read back. The canary planted in the launcher's environment and
/// in a credential is in no child's environment or command line.
///
/// LA-209, SE-016: noted the same way, a child has its control channel as standard input, nothing for its standard
/// output, the pipe into the log as standard error, and no other descriptor of the many the launcher has open. SE-012: nor
/// one that somebody has left open for the launcher itself.
#[test]
fn every_child_starts_with_the_constant_environment_alone() {
    let mut sandbox = Sandbox::new("child-environment");
    let canary = format!("s14envcanary{}", std::process::id());
    sandbox.environment = vec![
        ("RBW_PLANTED".to_owned(), canary.clone()),
        ("PATH".to_owned(), format!("/{canary}:/usr/bin:/bin")),
        ("RUST_LOG".to_owned(), "trace".to_owned()),
        ("RUST_BACKTRACE".to_owned(), "1".to_owned()),
        ("LANG".to_owned(), "C.UTF-8".to_owned()),
        ("RBITCOIN_RPC_WAIT_TIP_IDLE".to_owned(), canary.clone()),
    ];
    // The launcher's constant: PATH alone.
    assert_eq!(CHILD_ENVIRONMENT.map(|(name, _)| name), ["PATH"]);
    let mut expected: Vec<String> = CHILD_ENVIRONMENT
        .iter()
        .map(|(name, _)| format!("{name} same"))
        .collect();
    expected.sort_unstable();

    let probe = example(ENV_PROBE_EXAMPLE);
    let wrapped = |child: &str, target: PathBuf| {
        let dir = sandbox.exec.join(format!("env-{child}"));
        fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&probe, dir.join("run")).unwrap();
        std::os::unix::fs::symlink(target, dir.join("target")).unwrap();
        dir
    };
    let dirs = [
        wrapped("edge", edge_bin()),
        wrapped("chain", chain_bin()),
        wrapped("util", util_bin()),
        wrapped("wallet", wallet_bin()),
    ];
    let [edge_dir, chain_dir, util_dir, wallet_dir] = &dirs;
    let option = |option: &str, dir: &Path| format!("{option}={}", dir.join("run").display());
    let carol = format!("-rpcauth=carol:{canary}${}", "ab".repeat(32));
    let left_open = File::open(&probe).unwrap();
    fcntl_setfd(&left_open, FdFlags::empty()).unwrap();
    let mut launcher = sandbox.start(&[
        &option("-rbwedgebin", edge_dir),
        &option("-rbwchainbin", chain_dir),
        &option("-rbwutilbin", util_dir),
        &option("-rbwwalletdbin", wallet_dir),
        &carol,
    ]);
    launcher.wait_ready();
    let answer = launcher.root_call("createwallet", r#"["w"]"#);
    assert!(answer.contains(r#""name":"w""#), "{answer}");

    let number = left_open.as_raw_fd();
    let of_the_launcher = format!("/proc/{}/fd/{number}", launcher.child.id());
    assert_eq!(
        fs::canonicalize(of_the_launcher).unwrap(),
        fs::canonicalize(&probe).unwrap(),
        "the launcher has it"
    );

    let log = launcher.log();
    let lines = messages(&log);
    let wallet_marker = format!("/{WALLET_EXAMPLE}\0");
    let children = [
        ("rbw-edge", launcher.edge.get().unwrap(), edge_dir),
        (CHAIN.name, CHAIN.pid(&log), chain_dir),
        (UTIL.name, UTIL.pid(&log), util_dir),
        ("rbw-walletd", launcher.wallet_pids()[0], wallet_dir),
    ];
    for (name, pid, dir) in children {
        // The process the launcher started is the child itself, the wrapper gone.
        let child = match name {
            "rbw-edge" => is_edge(pid),
            "rbw-walletd" => is_process_of(pid, wallet_marker.as_bytes()),
            _ => [CHAIN, UTIL]
                .iter()
                .any(|helper| helper.name == name && helper.is(pid)),
        };
        assert!(child, "{name} is not pid {pid}");
        let record = read(&dir.join(format!("environment-{pid}")));
        let names: Vec<&str> = record.lines().collect();
        assert_eq!(names, expected, "the environment {name} started with");
        assert_eq!(
            read(&dir.join(format!("descriptors-{pid}"))),
            "0 socket\n1 /dev/null\n2 pipe\n",
            "the descriptors {name} started with"
        );
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        assert!(!contains(&cmdline, canary.as_bytes()), "argv of {name}");
        // And the launcher's account of it.
        assert_eq!(started_environment(&lines, name), ["PATH"], "{name}");
    }
    // The node is not confined: its environment is read directly, and holds no canary.
    let node = launcher.node.get().unwrap();
    let environ = fs::read(format!("/proc/{node}/environ")).unwrap();
    assert!(
        !contains(&environ, canary.as_bytes()),
        "environment of the node"
    );
    launcher.stop().stopped_cleanly();
}

// ------------------------------------------------------------------- binds and the cookie (TR-001, TR-023)

/// `-rpcbind` with `-rpcallowip`, `-rpccookiefile` and `-rpccookieperms`
/// (`core:test/functional/rpc_bind.py:30-46`, `rpc_users.py:86-119`).
#[test]
fn rpcbind_rpcallowip_rpccookiefile_and_rpccookieperms() {
    let sandbox = Sandbox::new("bind");
    let other = free_port();
    let bind = format!("-rpcbind=127.0.0.1:{other}");
    let mut launcher = sandbox.start(&[
        "-rpcallowip=127.0.0.1",
        &bind,
        "-rpccookiefile=my.cookie",
        "-rpccookieperms=group",
    ]);
    launcher.wait_ready();
    let path = sandbox.net().join("my.cookie");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let log = launcher.log();
    assert!(
        log.contains("Permissions used for cookie: rw-r-----\n"),
        "{log}"
    );
    let content = read(&path);
    let (user, password) = content.split_once(':').unwrap();
    // Only the address -rpcbind names listens; -rpcport's does not.
    assert_eq!(call(other, (user, password), "getblockcount").0, 200);
    assert!(TcpStream::connect(("127.0.0.1", launcher.port)).is_err());
    launcher.stop().stopped_cleanly();
    assert!(!path.exists());

    // -rpcbind alone is ignored with Core's warning, and the server is on loopback at -rpcport
    // (core:src/httpserver.cpp:224-226); an absolute -rpccookiefile is used as it is, `all` is 0644.
    let elsewhere = sandbox.tmp.join("elsewhere.cookie");
    let file = format!("-rpccookiefile={}", elsewhere.display());
    let mut launcher = sandbox.start(&[&bind, &file, "-rpccookieperms=all"]);
    launcher.wait_ready();
    assert_eq!(
        fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777,
        0o644
    );
    let log = launcher.log();
    assert!(
        log.contains("[warning] Option -rpcbind was ignored because -rpcallowip was not specified, refusing to allow everyone to connect\n"),
        "{log}"
    );
    let content = read(&elsewhere);
    let (user, password) = content.split_once(':').unwrap();
    assert_eq!(
        call(launcher.port, (user, password), "getblockcount").0,
        200
    );
    launcher.stop().stopped_cleanly();
    assert!(!elsewhere.exists());
}

/// `-server=0`: no listener, no cookie (`core:src/init.cpp:1633-1637`); the edge still runs and
/// judges whether the node serves (LA-067).
#[test]
fn without_server_nothing_listens_and_no_cookie_is_written() {
    let sandbox = Sandbox::new("noserver");
    let mut launcher = sandbox.start(&["-server=0"]);
    launcher.wait_ready();
    launcher.wait_serving();
    assert!(!sandbox.net().join(".cookie").exists());
    assert!(TcpStream::connect(("127.0.0.1", launcher.port)).is_err());
    let log = launcher.log();
    assert!(!log.contains("Binding RPC"), "{log}");
    launcher.stop().stopped_cleanly();
}

/// `-norpccookiefile` (`core:test/functional/rpc_users.py:121-138`): no cookie and Core's line; the
/// start is done all the same.
#[test]
fn norpccookiefile_writes_no_cookie() {
    let sandbox = Sandbox::new("nocookie");
    let mut launcher = sandbox.start(&[
        "-norpccookiefile",
        &format!("-rpcauth=rt:{RT_SALT}${RT_HASH}"),
    ]);
    launcher.wait_ready();
    assert!(!sandbox.net().join(".cookie").exists());
    let log = launcher.log();
    assert!(
        log.contains("RPC authentication cookie file generation is disabled.\n"),
        "{log}"
    );
    assert_eq!(
        call(launcher.port, ("rt", RT_PASSWORD), "getblockcount").0,
        200
    );
    launcher.stop().stopped_cleanly();
}

/// `init message: Done loading` is Core's last line of a start, after which no call answers `-28`
/// (`core:src/init.cpp:2409-2411`): it waits for a node that serves, and is logged once.
/// `core:test/functional/rpc_users.py:125-132` calls the moment it sees the line.
#[test]
fn done_loading_is_logged_when_the_node_serves() {
    let sandbox = Sandbox::new("done-loading");
    NodeScript {
        rpc_delay: Duration::from_millis(2500),
        ..NodeScript::default()
    }
    .on("getblockcount", Answer::result("7"))
    .write_to(&sandbox.node_dir())
    .unwrap();
    let mut launcher = sandbox.start(&[]);
    launcher.wait_for("the cookie", |run| {
        run.log()
            .contains("Using random cookie authentication.\n")
            .then_some(())
    });
    let auth = cookie(&sandbox.net());
    let auth = (auth.0.as_str(), auth.1.as_str());
    let (status, body) = call(launcher.port, auth, "getblockcount");
    assert_eq!(status, 500, "{body}");
    assert!(body.contains("\"code\":-28"), "{body}");
    assert!(
        !launcher.log().contains("Done loading"),
        "{}",
        launcher.log()
    );
    launcher.wait_ready();
    let (status, body) = call(launcher.port, auth, "getblockcount");
    assert_eq!(
        (status, body.as_str()),
        (200, "{\"result\":7,\"error\":null,\"id\":1}\n")
    );
    let log = launcher.log();
    let serving = log.find("The edge reports that the node serves\n").unwrap();
    assert!(serving < log.find("init message: Done loading\n").unwrap());
    launcher.stop().stopped_cleanly();
    let log = read(&sandbox.net().join("debug.log"));
    assert_eq!(log.matches("Done loading").count(), 1, "{log}");
}

/// `-startupnotify` runs once the edge's warmup is over (decision D16), whether the node serves or not, with the
/// last value on the command line as `GetArg` picks it (`core:src/init.cpp:768-776`, `:2425`;
/// `core:test/functional/feature_startupnotify.py`). Its failure is Core's line. The launcher does not wait for
/// it, and does not kill it at shutdown (LA-123).
#[test]
fn startupnotify_runs_once_and_is_neither_waited_for_nor_killed() {
    let sandbox = Sandbox::new("startupnotify");
    NodeScript {
        rpc_delay: Duration::from_millis(2500),
        ..NodeScript::default()
    }
    .write_to(&sandbox.node_dir())
    .unwrap();
    let dir = sandbox.data();
    let root = dir.to_str().unwrap();
    let command = format!("cd '{root}' && echo run >> started; exit 5");
    let mut launcher = sandbox.start(&[
        &format!("-startupnotify=echo first >> '{root}/started'"),
        &format!("-startupnotify={command}"),
    ]);
    let line = format!("Z [warning] runCommand error: system({command}) returned 1280\n");
    launcher.wait_for("the command's failure", |run| {
        run.log().contains(&line).then_some(())
    });
    let log = launcher.log();
    assert!(
        !log.contains("The edge reports that the node serves"),
        "{log}"
    );
    assert!(
        log.contains("Using random cookie authentication.\n"),
        "{log}"
    );
    launcher.wait_serving();
    launcher.stop().stopped_cleanly();
    assert_eq!(read(&dir.join("started")), "run\n");
    assert_eq!(launcher.log().matches("runCommand error").count(), 1);

    // One that is still running when the launcher stops.
    let command = format!(
        "cd '{root}' && echo run >> slow; n=0; \
         until [ -e released ] || [ $n -gt 600 ]; do n=$((n+1)); sleep 0.1; done; echo end >> slow"
    );
    let slow = dir.join("slow");
    let mut launcher = sandbox.start(&[&format!("-startupnotify={command}")]);
    launcher.wait_ready();
    launcher.wait_for("the command", |_| slow.exists().then_some(()));
    launcher.stop().stopped_cleanly();
    assert_eq!(read(&slow), "run\n");
    fs::write(dir.join("released"), "").unwrap();
    let deadline = Instant::now() + PATIENCE;
    while read(&slow) != "run\nend\n" {
        assert!(
            Instant::now() < deadline,
            "the command did not end: {}",
            read(&slow)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Under `-daemonwait` the process that the operator started ends when the start is over, with wallets and without
/// (LA-003, decision D16), and leaves a server behind that serves until it is stopped.
#[test]
fn daemonwait_ends_when_the_start_is_over_with_wallets_and_without() {
    for more in [&["-daemonwait"][..], &["-daemonwait", "-disablewallet"]] {
        let sandbox = Sandbox::new("daemonwait");
        let mut launcher = sandbox.start(more);
        let foreground = launcher.wait_end();
        assert_eq!(
            (foreground.status, foreground.stdout, foreground.stderr),
            (Some(0), format!("{CLIENT} starting\n"), String::new()),
            "{more:?}\n{}",
            launcher.report()
        );
        assert!(launcher.edge_alive(), "{more:?}\n{}", launcher.report());
        let (user, password) = cookie(&sandbox.net());
        let (status, body) = call(launcher.port, (&user, &password), "stop");
        assert_eq!(status, 200, "{more:?}: {body}");
        let deadline = Instant::now() + PATIENCE;
        while !launcher.log().contains("Shutdown done\n") {
            assert!(
                Instant::now() < deadline,
                "{more:?}: the server did not end\n{}",
                launcher.report()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!launcher.edge_alive() && !launcher.node_alive());
    }
}

/// With `-mocktime` on regtest the rest of the start waits until the node has that time (LA-057): a wallet that is
/// opened gives the node its transactions, and they are to come in at that time. So neither a wallet is opened nor
/// `-startupnotify` run before the node serves, which without the option is no matter
/// ([`startupnotify_runs_once_and_is_neither_waited_for_nor_killed`]).
#[test]
fn the_node_has_the_time_of_the_start_before_a_wallet_is_opened() {
    let sandbox = Sandbox::new("mocktime");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    let answer = launcher.root_call("createwallet", r#"["w"]"#);
    assert!(answer.contains(r#""name":"w""#), "{answer}");
    launcher.stop().stopped_cleanly();

    NodeScript {
        rpc_delay: Duration::from_millis(1500),
        ..NodeScript::default()
    }
    .on("setmocktime", Answer::result("null"))
    .write_to(&sandbox.node_dir())
    .unwrap();
    for wallet in ["-wallet=w", "-disablewallet"] {
        let mut launcher =
            sandbox.start(&[wallet, "-mocktime=1700000000", "-startupnotify=exit 5"]);
        let notified = "runCommand error: system(exit 5) returned 1280\n";
        launcher.wait_for("the command's failure", |run| {
            run.log().contains(notified).then_some(())
        });
        launcher.wait_ready();
        let log = launcher.log();
        let at = |text: &str| log.find(text);
        let serving = at("The edge reports that the node serves\n");
        assert!(serving.is_some() && serving < at(notified), "{log}");
        let loading = at("init message: Loading wallet…\n");
        assert_eq!(loading.is_some(), wallet == "-wallet=w", "{log}");
        assert!(loading.is_none() || serving < loading, "{log}");
        launcher.stop().stopped_cleanly();
    }
}

/// A node that does not take the time of the start ends it with the node's reason (LA-057), as an init error of the
/// launcher's own does: the node is stopped in order, and with `-daemonwait` the process that the operator started
/// fails too.
#[test]
fn a_time_that_the_node_does_not_take_is_an_init_error() {
    let sandbox = Sandbox::new("mocktime-refused");
    NodeScript::default()
        .on("setmocktime", Answer::error(-8, "Not that one"))
        .write_to(&sandbox.node_dir())
        .unwrap();
    let error = "rbitcoin-node does not take the time of -mocktime=1700000000: Not that one\n";
    let (run, log) = sandbox.run(&["-mocktime=1700000000", "-startupnotify=exit 5"]);
    run.failed_with(&format!("Error: {error}"));
    for never in ["the node serves", "runCommand", "Done loading"] {
        assert!(!log.contains(never), "{never}: {log}");
    }
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );

    let mut launcher = sandbox.start(&["-mocktime=1700000000", "-daemonwait"]);
    let foreground = launcher.wait_end();
    assert_eq!(
        (foreground.status, foreground.stdout, foreground.stderr),
        (
            Some(1),
            format!("{CLIENT} starting\n"),
            "Error during initialization - check debug.log for details\n".to_owned()
        ),
        "{}",
        launcher.report()
    );
    let deadline = Instant::now() + PATIENCE;
    while !launcher.log().contains("Shutdown done\n") {
        assert!(Instant::now() < deadline, "{}", launcher.report());
        std::thread::sleep(Duration::from_millis(20));
    }
    let log = launcher.log();
    assert!(log.contains(&format!("[error] {error}")), "{log}");
}

/// The peers of `-addnode` reach the node when it serves, in their order (LA-057). One that it does not take is a line
/// of the log and nothing more.
#[test]
fn the_peers_to_add_reach_the_node_when_it_serves() {
    let sandbox = Sandbox::new("addnode");
    NodeScript::default()
        .on("addnode", Answer::error(-8, "Not that one"))
        .write_to(&sandbox.node_dir())
        .unwrap();
    let mut launcher = sandbox.start(&["-addnode=192.0.2.7", "-addnode=some.node:4"]);
    launcher.wait_ready();
    let line =
        |peer: &str| format!("rbw-edge: the node did not take -addnode={peer}: Not that one\n");
    launcher.wait_for("the second peer", |run| {
        run.log().contains(&line("some.node:4")).then_some(())
    });
    let log = launcher.log();
    assert!(log.find(&line("192.0.2.7")) < log.find(&line("some.node:4")));
    assert_eq!(log.matches("did not take").count(), 2, "{log}");
    launcher.stop().stopped_cleanly();
}

/// The regtest genesis block (`core:src/kernel/chainparams.cpp:631-633`) and a header on it, as `getblockheader`
/// describes them.
const GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
const BLOCK_1: &str = "1482f62373a9658528c8aeaeabaa52d70cbde12d0b370d65c0ec2250a03c1957";

fn verbose_header(height: u32) -> String {
    let (hash, previous, merkle_root, time, nonce) = match height {
        0 => (
            GENESIS,
            String::new(),
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b".to_owned(),
            1_296_688_602,
            2,
        ),
        _ => (
            BLOCK_1,
            format!("\"previousblockhash\":\"{GENESIS}\","),
            "11".repeat(32),
            1_296_688_603,
            7,
        ),
    };
    format!(
        "{{\"bits\":\"207fffff\",\"chainwork\":\"{:064x}\",\"confirmations\":1,\"hash\":\"{hash}\",\
         \"height\":{height},\"mediantime\":{time},\"merkleroot\":\"{merkle_root}\",\"nTx\":1,\
         \"nonce\":{nonce},{previous}\"time\":{time},\"version\":1}}",
        2 * (height + 1)
    )
}

fn chain_info(height: u32, initial_download: bool, warnings: &str) -> Answer {
    let best = if height == 0 { GENESIS } else { BLOCK_1 };
    Answer::result(format!(
        "{{\"bestblockhash\":\"{best}\",\"blocks\":{height},\"chain\":\"regtest\",\"headers\":{height},\
         \"initialblockdownload\":{initial_download},\"pruned\":false,\"warnings\":[{warnings}]}}"
    ))
}

/// A node that is at its genesis block when it is first looked at and one block further from then on.
fn one_block(initial_download: bool, warnings: [&str; 2]) -> NodeScript {
    let hash = |hash: &str| Answer::result(format!("\"{hash}\""));
    NodeScript::default()
        .on("getblockhash", hash(GENESIS))
        .on("getbestblockhash", hash(GENESIS))
        .on("getbestblockhash", hash(BLOCK_1))
        .on("getblockheader", Answer::result(verbose_header(0)))
        .on("getblockheader", Answer::result(verbose_header(1)))
        .on(
            "getblockchaininfo",
            chain_info(0, initial_download, warnings[0]),
        )
        .on(
            "getblockchaininfo",
            chain_info(1, initial_download, warnings[1]),
        )
        .on(
            "waitforblockheight",
            Answer::result(format!("{{\"hash\":\"{BLOCK_1}\",\"height\":1}}")),
        )
}

/// `-blocknotify` runs for each block that comes outside the initial download, with its hash for every `%s`
/// (`core:src/init.cpp:2085-2094`), `-alertnotify` for each new warning, quoted and without the characters a shell
/// would read (`core:src/node/kernel_notifications.cpp:30-47`; `core:test/functional/feature_notifications.py`).
/// LA-120 to LA-124: the launcher runs them, on what `rbw-chain` tells it.
#[test]
fn blocknotify_and_alertnotify_run_on_what_rbw_chain_tells() {
    let sandbox = Sandbox::new("blocknotify");
    let first = r#""Unknown new rules activated (versionbit 28)""#;
    let second = format!(r#"{first},"'; touch owned; echo '$(touch owned)`touch owned`""#);
    one_block(false, [first, &second])
        .write_to(&sandbox.node_dir())
        .unwrap();
    let dir = sandbox.data();
    let root = dir.to_str().unwrap();
    let blocks = format!("-blocknotify=cd '{root}' && echo %s-%s >> blocks; exit 4");
    let mut launcher = sandbox.start(&[
        "-blocknotify=echo first > /nonexistent/file",
        &blocks,
        &format!("-alertnotify=cd '{root}' && echo %s >> alerts"),
    ]);
    launcher.wait_ready();
    let block = format!("{BLOCK_1}-{BLOCK_1}\n");
    let alerts = "Unknown new rules activated (versionbit 28)\n; touch owned; echo (touch owned)touch owned\n";
    launcher.wait_for("the commands", |_| {
        (read(&dir.join("blocks")) == block && read(&dir.join("alerts")).len() >= alerts.len())
            .then_some(())
    });
    // The failure of one is Core's line (LA-126).
    let line = format!(
        "Z [warning] runCommand error: system(cd '{root}' && echo {BLOCK_1}-{BLOCK_1} >> blocks; exit 4) returned 1024\n"
    );
    launcher.wait_for("the command's failure", |run| {
        run.log().contains(&line).then_some(())
    });
    launcher.stop().stopped_cleanly();
    // The two ran at once or one after the other.
    let mut lines: Vec<String> = read(&dir.join("alerts"))
        .lines()
        .map(str::to_owned)
        .collect();
    lines.sort();
    let mut expected: Vec<&str> = alerts.lines().collect();
    expected.sort_unstable();
    assert_eq!(lines, expected);
    assert_eq!(read(&dir.join("blocks")), block);
    assert!(!dir.join("owned").exists());
}

/// In the initial download no block is told; a warning is (`core:src/init.cpp:2088`).
#[test]
fn blocknotify_does_not_run_in_the_initial_download() {
    let sandbox = Sandbox::new("blocknotify-ibd");
    one_block(true, ["", r#""a warning""#])
        .write_to(&sandbox.node_dir())
        .unwrap();
    let dir = sandbox.data();
    let root = dir.to_str().unwrap();
    let mut launcher = sandbox.start(&[
        &format!("-blocknotify=echo %s >> '{root}/blocks'"),
        &format!("-alertnotify=echo %s >> '{root}/alerts'"),
    ]);
    // The warning comes with the block, and after it.
    launcher.wait_for("the alert", |_| {
        (read(&dir.join("alerts")) == "a warning\n").then_some(())
    });
    launcher.stop().stopped_cleanly();
    assert!(!dir.join("blocks").exists());
}

// ----------------------------------------------------------------------- start errors (LA-008, LA-011)

/// The launcher's own texts for the RPC options, before any child is started
/// (`core:src/init.cpp:1079-1083`, `:1288-1326`, `core:src/httpserver.cpp:90-114`,
/// `core:src/httprpc.cpp:255-310`; `core:test/functional/rpc_bind.py:48-59`, `:84-101`,
/// `rpc_users.py:157-176`).
#[test]
fn bad_rpc_options_are_cores_init_errors_and_start_nothing() {
    let sandbox = Sandbox::new("options");
    let invalid_subnet = "Error: Invalid -rpcallowip subnet specification: 1.2.3.4/33. Valid values are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0), a network/CIDR (e.g. 1.2.3.4/24), all ipv4 (0.0.0.0/0), or all ipv6 (::/0). RFC4193 is allowed only if -cjdnsreachable=0.\n";
    let cases: [(&[&str], String, &str); 7] = [
        (
            &["-rpcport=0"],
            "Error: Invalid port specified in -rpcport: '0'\n".into(),
            "",
        ),
        (
            &["-rpcbind=127.0.0.1:0"],
            "Error: Invalid port specified in -rpcbind: '127.0.0.1:0'\n".into(),
            "",
        ),
        (
            &["-rpcmaxconnections=0"],
            "Error: -rpcmaxconnections must be greater than zero. Use -server=0 to disable HTTP.\n"
                .into(),
            "",
        ),
        (
            &["-rpcallowip=1.2.3.4/33"],
            format!("{invalid_subnet}{HTTP_SERVER_ERROR}"),
            "[error] Invalid -rpcallowip subnet specification: 1.2.3.4/33.",
        ),
        (
            &["-rpcauth=foo"],
            HTTP_SERVER_ERROR.into(),
            "[warning] Invalid -rpcauth argument.\n",
        ),
        (
            &["-rpcauth"],
            HTTP_SERVER_ERROR.into(),
            "[warning] Invalid -rpcauth argument.\n",
        ),
        (
            &["-rpccookieperms=world"],
            HTTP_SERVER_ERROR.into(),
            "[error] Invalid -rpccookieperms=world; must be one of 'owner', 'group', or 'all'.\n",
        ),
    ];
    for (options, stderr, logged) in cases {
        let (run, log) = sandbox.run(options);
        run.failed_with(&stderr);
        assert!(log.contains(logged), "{options:?}: {log}");
        assert!(!sandbox.node_started(), "{options:?}: a node was started");
        assert!(!sandbox.net().join("bitcoind.pid").exists());
    }
}

/// A port that is taken: the launcher binds nothing, which is Core's init error before anything is
/// started, as Core binds before it loads anything (`core:src/httpserver.cpp:1367-1387`,
/// `core:src/init.cpp:781-787`, `:1635-1636`; TR-001, LA-211).
#[test]
fn a_taken_port_is_cores_init_error_and_starts_nothing() {
    let sandbox = Sandbox::new("taken");
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = held.local_addr().unwrap().port();
    let bind = format!("-rpcbind=127.0.0.1:{taken}");
    let (run, log) = sandbox.run(&["-rpcallowip=127.0.0.1", &bind]);
    run.failed_with(HTTP_SERVER_ERROR);
    assert!(!sandbox.node_started());
    assert!(!log.contains("Started rbw-"), "{log}");
    assert!(!sandbox.net().join(".cookie").exists());
    assert!(!sandbox.net().join("bitcoind.pid").exists());
    // Core's lines in Core's order, then the launcher's error.
    let lines = messages(&log);
    let binding = lines
        .iter()
        .position(|l| *l == format!("Binding RPC on address 127.0.0.1 port {taken}"))
        .unwrap_or_else(|| panic!("{log}"));
    let failed = lines
        .iter()
        .position(|l| {
            l.starts_with(&format!(
                "[warning] Binding RPC on address 127.0.0.1:{taken} failed"
            ))
        })
        .unwrap_or_else(|| panic!("{log}"));
    let none = lines
        .iter()
        .position(|l| *l == "[error] Unable to bind any endpoint for RPC server")
        .unwrap_or_else(|| panic!("{log}"));
    let error = lines
        .iter()
        .position(|l| *l == "[error] Unable to start HTTP server. See debug log for details.")
        .unwrap_or_else(|| panic!("{log}"));
    assert!(binding < failed && failed < none && none < error, "{log}");
    assert!(
        lines[failed].ends_with(&format!(
            "Unable to bind to 127.0.0.1:{taken} on this computer. {CLIENT} is probably already running."
        )),
        "{log}"
    );
    drop(held);
}

/// LA-212: the cookie is in place from the bind on, before the node is started, as Core's is right after its
/// bind (`core:src/init.cpp:778-790`). `bitcoin-cli -rpcwait` reads the cookie once, before it connects, and does
/// not retry an HTTP 401 (`core:src/bitcoin-cli.cpp:1210-1214`, `:1237-1255`, `:1300-1321`): started beside a
/// launcher that wrote the cookie only once the edge listened, it found none and failed at once (the bisq-musig
/// lab, 2026-12-20). A call made with the cookie while the node is still starting waits in the socket's queue and
/// is answered once the edge is up.
#[test]
fn the_cookie_is_in_place_before_the_node_is_started() {
    let sandbox = Sandbox::new("cookie-first");
    NodeScript {
        health_delay: Duration::from_secs(2),
        ..NodeScript::default()
    }
    .on("getblockcount", Answer::result("7"))
    .write_to(&sandbox.node_dir())
    .unwrap();
    let mut launcher = sandbox.start(&[]);
    let path = sandbox.net().join(".cookie");
    launcher.wait_for("the cookie", |_| path.exists().then_some(()));
    // The node has not published its health address yet: nothing but the launcher serves the port.
    let log = launcher.log();
    assert!(!log.contains("rbitcoin-node is up: "), "{log}");
    assert!(!log.contains("Started rbw-edge (pid "), "{log}");
    let auth = cookie(&sandbox.net());
    let auth = (auth.0.as_str(), auth.1.as_str());
    let (status, body) = call(launcher.port, auth, "getblockcount");
    let log = launcher.log();
    assert!(log.contains("rbitcoin-node is up: "), "{log}");
    assert!(
        status == 200 || (status == 500 && body.contains("\"code\":-28")),
        "{status} {body}"
    );
    launcher.wait_ready();
    let (status, body) = call(launcher.port, auth, "getblockcount");
    assert_eq!(
        (status, body.as_str()),
        (200, "{\"result\":7,\"error\":null,\"id\":1}\n")
    );
    launcher.stop().stopped_cleanly();
    assert!(!path.exists());
}

/// `.cookie.tmp` as a directory: Core's warning and init error, and no cookie
/// (`core:test/functional/rpc_users.py:184-190`, `core:src/rpc/request.cpp:118-121`). The cookie is written
/// right after the bind (LA-212), so the node is never started, as Core stops before it loads anything
/// (`core:src/init.cpp:778-790`).
#[test]
fn a_cookie_that_cannot_be_written_fails_the_start() {
    let sandbox = Sandbox::new("cookie-dir");
    fs::create_dir_all(sandbox.net().join(".cookie.tmp")).unwrap();
    let (run, log) = sandbox.run(&[]);
    run.failed_with(HTTP_SERVER_ERROR);
    let warning = format!(
        "[warning] Unable to open cookie authentication file {} for writing\n",
        sandbox.net().join(".cookie.tmp").display()
    );
    assert!(log.contains(&warning), "{log}");
    assert!(!sandbox.net().join(".cookie").exists());
    assert!(!sandbox.node_started(), "{log}");
}

/// The edge binary: `-rbwedgebin` empty, or naming nothing, is an init error once the node is up, and
/// the node is stopped (section 2.4, LA-209).
#[test]
fn an_edge_that_cannot_be_started_fails_the_start_and_stops_the_node() {
    let sandbox = Sandbox::new("edgebin");
    for bad in ["-rbwedgebin=", "-norbwedgebin"] {
        let (run, _) = sandbox.run(&[bad]);
        run.failed_with(&format!(
            "Error: -rbwedgebin must be the path of the {EDGE_NAME} binary\n"
        ));
        assert_eq!(
            read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
            NODE_STOPPED
        );
    }
    let missing = sandbox.exec.join("nowhere/rbw-edge");
    let (run, _) = sandbox.run(&[&format!("-rbwedgebin={}", missing.display())]);
    run.failed_with(&format!(
        "Error: Unable to start rbw-edge '{}': No such file or directory (2)\n",
        missing.display()
    ));
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );
}

/// The same for `rbw-chain` and `rbw-util`, which are started first: what would come after one of them is not.
#[test]
fn a_helper_that_cannot_be_started_fails_the_start_and_stops_the_node() {
    for (helper, next) in [(CHAIN, "Started rbw-util"), (UTIL, "Started rbw-edge")] {
        let Helper { name, option, .. } = helper;
        let sandbox = Sandbox::new(&format!("no-{name}"));
        for bad in [format!("{option}="), format!("-no{}", &option[1..])] {
            let (run, _) = sandbox.run(&[&bad]);
            run.failed_with(&format!(
                "Error: {option} must be the path of the {name} binary\n"
            ));
        }
        let missing = sandbox.exec.join("nowhere").join(name);
        let (run, log) = sandbox.run(&[&format!("{option}={}", missing.display())]);
        run.failed_with(&format!(
            "Error: Unable to start {name} '{}': No such file or directory (2)\n",
            missing.display()
        ));
        assert!(!log.contains(next), "{log}");
        assert_eq!(
            read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
            NODE_STOPPED
        );
        let quits = sandbox.script("quits", "head -c 1 >/dev/null\nexit 3");
        let (run, log) = sandbox.run(&[&format!("{option}={}", quits.display())]);
        run.failed_with(&format!(
            "Error: {name} exited unexpectedly (exit status 3).\n"
        ));
        assert!(!log.contains(next), "{log}");
        // The edge is a process of ours and of this build, and not this one.
        let edge = edge_bin();
        let (run, _) = sandbox.run(&[&format!("{option}={}", edge.display())]);
        run.failed_with(&format!(
            "Error: Cannot use {name} '{}': {}\n",
            edge.display(),
            HelloMismatch::Role { theirs: Role::Edge }
        ));
        assert_eq!(
            read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
            NODE_STOPPED
        );
    }
}

/// A program in the edge's place that is not the edge: one that ends after reading the launcher's
/// hello is an unexpected child exit, and what it wrote to stderr that is not a log line is logged
/// whole as a warning (LA-008, LA-210, LA-214); one that sends what is no frame breaks the channel.
#[test]
fn a_child_that_is_not_the_edge_fails_the_start() {
    let sandbox = Sandbox::new("impostor");
    let quits = sandbox.script(
        "quits",
        "head -c 1 >/dev/null\necho 'not a log line' >&2\nexit 3",
    );
    let (run, log) = sandbox.run(&[&format!("-rbwedgebin={}", quits.display())]);
    run.failed_with("Error: rbw-edge exited unexpectedly (exit status 3).\n");
    assert!(
        log.contains("[warning] rbw-edge: unexpected output: not a log line\n"),
        "{log}"
    );
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );

    let garbles = sandbox.script(
        "garbles",
        "head -c 1 >/dev/null\nprintf 'xxxx' >&0\nexec sleep 2",
    );
    let (run, _) = sandbox.run(&[&format!("-rbwedgebin={}", garbles.display())]);
    assert_eq!(run.status, Some(1), "{run:?}");
    assert!(
        run.stderr
            .starts_with("Error: rbw-edge broke its control channel: ")
            && run.stderr.ends_with('\n')
            && run.stderr.lines().count() == 1,
        "{run:?}"
    );
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );
}

/// A program that speaks the control protocol wrongly. A `hello` from another build or from another
/// program is refused with the reason (LA-210, LA-217); a message out of its place ends the start
/// (LA-210). The program writes its frames, made here with `rbw_ipc`, once it has the launcher's
/// `hello`, and stays a few seconds so that the launcher reads them before it sees the program go.
#[test]
fn a_child_that_speaks_the_protocol_wrongly_fails_the_start() {
    let sandbox = Sandbox::new("protocol");
    let impostor = |name: &str, messages: &[Message]| -> PathBuf {
        let frames = sandbox.exec.join(format!("{name}.frames"));
        let bytes: Vec<u8> = messages
            .iter()
            .flat_map(|message| message.encode().unwrap())
            .collect();
        fs::write(&frames, bytes).unwrap();
        let body = format!(
            "head -c 1 >/dev/null\ncat '{}' >&0\nexec sleep 3",
            frames.display()
        );
        sandbox.script(name, &body)
    };
    let other_build = impostor(
        "other-build",
        &[Message::Hello(Hello::new(Role::Edge, "not-this-build"))],
    );
    let other_role = impostor(
        "other-role",
        &[Message::Hello(Hello::new(Role::Launcher, BUILD_IDENTITY))],
    );
    for (program, mismatch) in [
        (
            &other_build,
            HelloMismatch::Build {
                theirs: "not-this-build".to_owned(),
            },
        ),
        (
            &other_role,
            HelloMismatch::Role {
                theirs: Role::Launcher,
            },
        ),
    ] {
        let (run, _) = sandbox.run(&[&format!("-rbwedgebin={}", program.display())]);
        run.failed_with(&format!(
            "Error: Cannot use rbw-edge '{}': {mismatch}\n",
            program.display()
        ));
        assert_eq!(
            read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
            NODE_STOPPED
        );
    }
    // node_serving before listeners_bound.
    let early = impostor(
        "early",
        &[
            Message::Hello(Hello::new(Role::Edge, BUILD_IDENTITY)),
            Message::NodeServing,
        ],
    );
    let (run, _) = sandbox.run(&[&format!("-rbwedgebin={}", early.display())]);
    run.failed_with(
        "Error: rbw-edge sent the control message node_serving where it has no place\n",
    );
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );

    // What it gives as the reason for its end is a message for the user, and nothing that a terminal acts on (LA-011).
    let reason = impostor(
        "reason",
        &[
            Message::Hello(Hello::new(Role::Edge, BUILD_IDENTITY)),
            Message::InitError {
                text: "no\u{1b}[2J way\r\nat all".to_owned(),
            },
        ],
    );
    let (run, _) = sandbox.run(&[&format!("-rbwedgebin={}", reason.display())]);
    run.failed_with("Error: no\\x1b[2J way\\x0d\nat all\n");
}

// ------------------------------------------------------------------- the end of the warmup (LA-211, decision D16)

/// Frames of the control protocol in a file of the sandbox, for a stand-in of the edge to write.
fn frames(sandbox: &Sandbox, name: &str, messages: &[Message]) -> PathBuf {
    let path = sandbox.exec.join(format!("{name}.frames"));
    let bytes: Vec<u8> = messages
        .iter()
        .flat_map(|message| message.encode().unwrap())
        .collect();
    fs::write(&path, bytes).unwrap();
    path
}

/// What an edge says before it serves: its hello, and that it listens.
fn edge_greeting() -> Vec<Message> {
    vec![
        Message::Hello(Hello::new(Role::Edge, BUILD_IDENTITY)),
        Message::ListenersBound { addrs: Vec::new() },
    ]
}

/// The text of the launcher's error for an edge that says `warmup_ended` where it has no place.
const WARMUP_ENDED_OUT_OF_PLACE: &str =
    "Error: rbw-edge sent the control message warmup_ended where it has no place\n";

/// `warmup_ended` where it has no place ends the launcher, as any message of the edge out of its place does: with
/// `-disablewallet`, where the launcher sends no `warmup_finished` and the warmup is over at once; while the wallets of
/// the startup are being opened, which is before `warmup_finished`; and a second time, the first one being taken: the
/// warmup is over and `-startupnotify` runs.
#[test]
fn a_warmup_ended_out_of_its_place_ends_the_launcher() {
    let sandbox = Sandbox::new("warmup-out-of-place");
    let impostor = |name: &str, more: &[Message]| -> PathBuf {
        let frames = frames(&sandbox, name, &[edge_greeting(), more.to_vec()].concat());
        let body = format!(
            "head -c 1 >/dev/null\ncat '{}' >&0\nexec sleep 3",
            frames.display()
        );
        sandbox.script(&format!("{name}-edge"), &body)
    };
    let edge = |program: &Path| format!("-rbwedgebin={}", program.display());
    let marker = |name: &str| sandbox.data().join(name);
    let notify = |name: &str| format!("-startupnotify=echo warm > '{}'", marker(name).display());

    let disabled = impostor("disabled", &[Message::WarmupEnded]);
    let (run, _) = sandbox.run(&["-disablewallet", &edge(&disabled)]);
    run.failed_with(WARMUP_ENDED_OUT_OF_PLACE);
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );

    // No wallet of the startup: `warmup_finished` goes out at the first turn, and the first `warmup_ended` is taken.
    let twice = impostor("twice", &[Message::WarmupEnded, Message::WarmupEnded]);
    let (run, _) = sandbox.run(&[&notify("twice"), &edge(&twice)]);
    run.failed_with(WARMUP_ENDED_OUT_OF_PLACE);
    let deadline = Instant::now() + PATIENCE;
    while read(&marker("twice")) != "warm\n" {
        assert!(Instant::now() < deadline, "-startupnotify did not run");
        std::thread::sleep(Duration::from_millis(20));
    }

    // A wallet of the startup that is still being opened.
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    let answer = launcher.root_call("createwallet", r#"["w"]"#);
    assert!(answer.contains(r#""name":"w""#), "{answer}");
    launcher.stop().stopped_cleanly();
    let early = impostor("early", &[Message::WarmupEnded]);
    let (run, log) = sandbox.run(&["-wallet=w", &notify("early"), &edge(&early)]);
    run.failed_with(WARMUP_ENDED_OUT_OF_PLACE);
    assert!(log.contains("init message: Loading wallet…\n"), "{log}");
    assert!(!marker("early").exists());
    assert!(!log.contains("Done loading"), "{log}");
}

/// `init message: Done loading` is logged once, when both have happened, in either order: the edge's warmup is over
/// (`warmup_ended`) and the node serves (`node_serving`). Neither alone logs it, and the node serving again does not
/// log it again (LA-067).
#[test]
fn done_loading_waits_for_both_the_warmup_and_the_node_and_is_logged_once() {
    let sandbox = Sandbox::new("warmup-order");
    for (name, first, then) in [
        (
            "served",
            Message::NodeServing,
            [Message::WarmupEnded, Message::NodeServing],
        ),
        (
            "warm",
            Message::WarmupEnded,
            [Message::NodeServing, Message::NodeServing],
        ),
    ] {
        let first = frames(&sandbox, name, &[edge_greeting(), vec![first]].concat());
        let then = frames(&sandbox, &format!("{name}-then"), &then);
        let released = sandbox.exec.join(format!("{name}.released"));
        let done = sandbox.exec.join(format!("{name}.done"));
        let wait = |file: &Path| {
            format!(
                "n=0; until [ -e '{}' ] || [ $n -gt 1200 ]; do n=$((n+1)); sleep 0.1; done",
                file.display()
            )
        };
        let body = format!(
            "head -c 1 >/dev/null\ncat '{}' >&0\n{}\ncat '{}' >&0\n{}\nexit 0",
            first.display(),
            wait(&released),
            then.display(),
            wait(&done)
        );
        let program = sandbox.script(&format!("{name}-edge"), &body);
        let marker = sandbox.data().join(format!("{name}.warm"));
        let mut launcher = sandbox.start(&[
            &format!("-rbwedgebin={}", program.display()),
            &format!("-startupnotify=echo warm > '{}'", marker.display()),
        ]);
        let serving = "The edge reports that the node serves\n";
        // What the edge said first has been heard.
        launcher.wait_for(name, |run| match name {
            "served" => run.log().contains(serving).then_some(()),
            _ => marker.exists().then_some(()),
        });
        std::thread::sleep(Duration::from_millis(500));
        let log = launcher.log();
        assert!(!log.contains("Done loading"), "{name}: {log}");
        assert_eq!(marker.exists(), name == "warm", "{name}: {log}");
        fs::write(&released, "").unwrap();
        launcher.wait_for("the second serving", |run| {
            (run.log().matches(serving).count() == 2).then_some(())
        });
        let log = launcher.log();
        assert_eq!(log.matches("Done loading").count(), 1, "{name}: {log}");
        let done_loading = log.find("init message: Done loading\n").unwrap();
        assert!(log.find(serving).unwrap() < done_loading, "{name}: {log}");
        // `-startupnotify` is started when the warmup is over, and not waited for.
        launcher.wait_for("-startupnotify", |_| marker.exists().then_some(()));
        fs::write(&done, "").unwrap();
        launcher
            .wait_exit()
            .failed_with("Error: rbw-edge exited unexpectedly (exit status 0).\n");
        assert_eq!(
            read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
            NODE_STOPPED
        );
    }
}

// ----------------------------------------------------------------- children that end (LA-008, LA-068, LA-213)

/// The edge ends while it serves: an unexpected child exit, and the node is stopped in order.
#[test]
fn an_edge_that_dies_while_running_ends_the_launcher_with_status_1() {
    let sandbox = Sandbox::new("edge-dies");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    let edge = launcher.edge.get().unwrap();
    kill_process(Pid::from_raw(edge).unwrap(), Signal::KILL).unwrap();
    launcher
        .wait_exit()
        .failed_with("Error: rbw-edge exited unexpectedly (signal 9).\n");
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );
    assert!(!sandbox.net().join(".cookie").exists());
}

/// `rbw-chain` or `rbw-util` ends while the edge serves: an unexpected child exit; the edge, the other one and the
/// node are stopped in order.
#[test]
fn a_helper_that_dies_while_running_ends_the_launcher_with_status_1() {
    for (helper, other) in [(CHAIN, UTIL), (UTIL, CHAIN)] {
        let sandbox = Sandbox::new(&format!("{}-dies", helper.name));
        // The edge's line about its end is one of that category.
        let mut launcher = sandbox.start(&["-debug=http"]);
        launcher.wait_ready();
        let log = launcher.log();
        let (pid, other_pid) = (helper.pid(&log), other.pid(&log));
        assert!(helper.is(pid) && other.is(other_pid));
        kill_process(Pid::from_raw(pid).unwrap(), Signal::KILL).unwrap();
        launcher.wait_exit().failed_with(&format!(
            "Error: {} exited unexpectedly (signal 9).\n",
            helper.name
        ));
        assert!(!other.is(other_pid));
        assert_eq!(
            read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
            NODE_STOPPED
        );
        assert!(!sandbox.net().join(".cookie").exists());
        let log = launcher.log();
        assert!(log.contains("Stopped HTTP server"), "{log}");
    }
}

/// A launcher that is killed takes `rbw-chain` and `rbw-util` with it: the end of the channel is the launcher's end
/// (SE-018).
#[test]
fn helpers_whose_launcher_is_killed_end() {
    let sandbox = Sandbox::new("orphans");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    let log = launcher.log();
    let helpers = [CHAIN, UTIL].map(|helper| (helper, helper.pid(&log)));
    launcher.signal(Signal::KILL);
    let begun = Instant::now();
    for (helper, pid) in helpers {
        while helper.is(pid) {
            assert!(
                begun.elapsed() < PATIENCE,
                "{} outlived its launcher",
                helper.name
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The node ends while the edge serves: LA-068's error, without the node's `Error:` lines once it
/// served (LA-066), and the edge is stopped first, cleanly.
#[test]
fn a_node_that_dies_while_the_edge_serves_ends_the_launcher_with_status_1() {
    let sandbox = Sandbox::new("node-dies");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    launcher.wait_serving();
    let node = launcher.node.get().unwrap();
    kill_process(Pid::from_raw(node).unwrap(), Signal::KILL).unwrap();
    launcher.wait_exit().failed_with(&format!(
        "Error: rbitcoin-node exited unexpectedly (signal 9). Its log is {}.\n",
        sandbox.node_dir().join("node.log").display()
    ));
    assert!(!sandbox.net().join(".cookie").exists());
    assert!(!sandbox.net().join("bitcoind.pid").exists());
}

// --------------------------------------------------------------------- stops during the bring-up (LA-008)

/// SIGTERM while the edge is being brought up: the edge is let finish and then told `shutdown`, no
/// cookie is left, and the exit is a clean one (`core:src/init.cpp:1945-1947`).
#[test]
fn sigterm_during_the_bring_up_is_a_clean_shutdown() {
    let sandbox = Sandbox::new("early-term");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_for("the edge to be started", |run| {
        run.log().contains("Started rbw-edge (pid ").then_some(())
    });
    launcher.signal(Signal::TERM);
    launcher.wait_exit().stopped_cleanly();
    assert!(!sandbox.net().join(".cookie").exists());
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );
    let log = launcher.log();
    assert!(log.ends_with("Shutdown done\n"), "{log}");
}

/// The body of a stand-in for a child that does what a SIGINT or SIGTERM for the launcher's process group does to a
/// child that is being started, before it is in a group of its own (LA-215): the launcher gets `to_launcher`, and the
/// child ends by `to_itself`. A shell that outlived its own signal would exit with status 9.
fn ended_with(to_launcher: &str, to_itself: &str) -> String {
    format!("kill -{to_launcher} $PPID\nkill -{to_itself} $$\nexit 9")
}

/// A Ctrl-C, or a SIGTERM for the whole process group, that reaches a child while it is being started ends that
/// child as well as asking the launcher to stop (LA-215). The child went with the shutdown that was asked for: the
/// start ends as a requested one, what was started is stopped in order, and the exit is a clean one (LA-008).
#[test]
fn a_child_that_the_stop_signal_ends_as_it_is_started_goes_with_the_shutdown() {
    let sandbox = Sandbox::new("stop-in-spawn");
    for (option, name, signal) in [
        ("-rbwchainbin", "rbw-chain", "INT"),
        ("-rbwutilbin", "rbw-util", "INT"),
        ("-rbwedgebin", "rbw-edge", "INT"),
        ("-rbwchainbin", "rbw-chain", "TERM"),
        ("-rbwedgebin", "rbw-edge", "TERM"),
    ] {
        let child = sandbox.script(&format!("{name}-{signal}"), &ended_with(signal, signal));
        let (run, log) = sandbox.run(&[&format!("{option}={}", child.display())]);
        run.stopped_cleanly();
        let lines = messages(&log);
        let ended = format!("{name} was ended by SIG{signal} while it was being started");
        let at = |text: &str| lines.iter().position(|line| *line == text);
        assert!(at(&ended).is_some(), "{log}");
        assert_eq!(
            at("Shutdown requested. Exiting."),
            at(&ended).map(|at| at + 1),
            "{log}"
        );
        assert!(log.ends_with("Shutdown done\n"), "{log}");
        assert!(!log.contains("unexpectedly"), "{log}");
        assert!(!sandbox.net().join(".cookie").exists());
        assert_eq!(
            read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
            NODE_STOPPED
        );
    }
    // Not so a child that a signal ends while that signal did not ask for shutdown: SIGINT with nothing sent to the
    // launcher, or SIGINT when the launcher was sent SIGTERM.
    for (to_launcher, case) in [("0", "alone"), ("TERM", "other")] {
        let child = sandbox.script(&format!("chain-{case}"), &ended_with(to_launcher, "INT"));
        let (run, _) = sandbox.run(&[&format!("-rbwchainbin={}", child.display())]);
        run.failed_with("Error: rbw-chain exited unexpectedly (signal 2).\n");
        assert_eq!(
            read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
            NODE_STOPPED
        );
    }
}

/// `stop` as early as a client can call it: from the moment the edge listens, before the launcher is
/// done with its start (`core:test/functional/feature_shutdown.py`; LA-009).
#[test]
fn stop_as_soon_as_the_edge_listens_is_a_clean_shutdown() {
    let sandbox = Sandbox::new("early-stop");
    let password = "-rpcpassword=early";
    let mut launcher = sandbox.start(&["-rpcuser=u", password]);
    let port = launcher.port;
    let reply = launcher.wait_for("an answer to stop", |_| {
        TcpStream::connect(("127.0.0.1", port)).ok()?;
        let reply = call(port, ("u", "early"), "stop");
        // Before the edge's warmup is over the answer is Core's -28 (core:src/rpc/server.cpp:865),
        // and the call is made again.
        (reply.0 == 200).then_some(reply)
    });
    assert_eq!(
        reply.1,
        format!("{{\"result\":\"{CLIENT} stopping\",\"error\":null,\"id\":1}}\n")
    );
    launcher.wait_exit().stopped_cleanly();
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );
}

// ------------------------------------------------------------- the installation (LA-209, LA-012, section 8)

/// The edge is looked for beside the launcher's executable under this build's name for it, never the
/// other build's (section 2.4, LA-209, decision D14), and `rbw-chain` and `rbw-util` beside it under the one name
/// each has, as a lab job installs them: hard links into one
/// directory, the launcher under the name `bitcoind` (LA-012). The client name comes from the profile
/// file beside the conformance launcher (decision D8), which the product never reads.
#[test]
fn the_edge_is_looked_for_beside_the_launcher_by_default() {
    let sandbox = Sandbox::new("beside");
    let bin = sandbox.exec.join("bin");
    let bitcoind = bin.join("bitcoind");
    fs::hard_link(LAUNCHER, &bitcoind).unwrap();
    let port = free_port();
    let args: Vec<String> = sandbox
        .arguments(port, &[])
        .into_iter()
        .filter(|arg| {
            !["-rbwedgebin=", "-rbwutilbin=", "-rbwchainbin="]
                .iter()
                .any(|option| arg.starts_with(option))
        })
        .collect();
    let run = || sandbox.spawn(&bitcoind, &args, port).wait_exit();
    for Helper {
        name,
        example: built,
        ..
    } in [CHAIN, UTIL]
    {
        run().failed_with(&format!(
            "Error: Unable to start {name} '{}': No such file or directory (2)\n",
            bin.join(name).display()
        ));
        fs::hard_link(example(built), bin.join(name)).unwrap();
        // The earlier node's file would give the new start that node's pid, and show a start where none was.
        fs::remove_file(sandbox.node_dir().join(STARTED_FILE_NAME)).unwrap();
    }

    // The other build's edge alone is no edge for this one.
    let other = if EDGE_NAME == "rbw-edge" {
        "rbw-edge-conformance"
    } else {
        "rbw-edge"
    };
    fs::hard_link(edge_bin(), bin.join(other)).unwrap();
    let missing = format!(
        "Error: Unable to start rbw-edge '{}': No such file or directory (2)\n",
        bin.join(EDGE_NAME).display()
    );
    // A profile file that names no profile stops the conformance build before anything is started.
    fs::write(bin.join(PROFILE_FILE), "Satoshi\n").unwrap();
    match BAD_PROFILE {
        Some(text) => {
            run().failed_with(&format!("Error: {text}\n"));
            assert!(!sandbox.node_started());
        }
        None => run().failed_with(&missing),
    }
    fs::write(bin.join(PROFILE_FILE), "Bitcoin Core\n").unwrap();
    run().failed_with(&missing);
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );

    fs::hard_link(edge_bin(), bin.join(EDGE_NAME)).unwrap();
    // The earlier node's file would give the new start that node's pid.
    fs::remove_file(sandbox.node_dir().join(STARTED_FILE_NAME)).unwrap();
    let mut launcher = sandbox.spawn(&bitcoind, &args, port);
    launcher.wait_ready();
    let auth = cookie(&sandbox.net());
    assert_eq!(call(port, (&auth.0, &auth.1), "getblockcount").0, 200);
    // The edge is the one beside the launcher: its pid's command line names that file.
    let edge = launcher.edge.get().unwrap();
    let cmdline = read(Path::new(&format!("/proc/{edge}/cmdline")));
    assert_eq!(cmdline, format!("{}\0", bin.join(EDGE_NAME).display()));
    // The profile's name where Core's texts name the client (LA-009).
    let client = PROFILE.unwrap_or(CLIENT);
    let (status, body) = call(port, (&auth.0, &auth.1), "stop");
    assert_eq!(
        (status, body.as_str()),
        (
            200,
            format!("{{\"result\":\"{client} stopping\",\"error\":null,\"id\":1}}\n").as_str()
        )
    );
    launcher.wait_exit().stopped_cleanly();
    let log = launcher.log();
    assert!(log.contains(&format!("Z {client} version v")), "{log}");
}

/// Mainnet (LA-143): the conformance build refuses it with an init error before anything is started;
/// the product does not, and goes on to the next check, here Core's for `-rpcport`
/// (`core:src/init.cpp:1288-1299`).
#[test]
fn mainnet_is_refused_by_the_conformance_build_only() {
    let sandbox = Sandbox::new("mainnet");
    let args = [
        format!("-datadir={}", sandbox.data().display()),
        "-chain=main".to_owned(),
        "-printtoconsole=0".to_owned(),
        format!("-rbwnodebin={}", sandbox.node_bin().display()),
        format!("-rbwedgebin={}", edge_bin().display()),
        format!("-rbwutilbin={}", util_bin().display()),
        format!("-rbwchainbin={}", chain_bin().display()),
        "-rpcport=0".to_owned(),
    ];
    let run = sandbox.spawn(Path::new(LAUNCHER), &args, 0).wait_exit();
    let expected = MAINNET_REFUSED.map_or_else(
        || "Error: Invalid port specified in -rpcport: '0'\n".to_owned(),
        |text| format!("Error: {text}\n"),
    );
    run.failed_with(&expected);
    assert!(
        !sandbox
            .data()
            .join("rbitcoin")
            .join(STARTED_FILE_NAME)
            .exists()
    );
}

/// `-blocksdir`: Core's check that the directory exists and Core's lock on the blocks directory beneath it
/// (`core:src/init.cpp:998-1000`, `:1230-1245`), which `feature_filelock.py` (`:36-38`) asks of a second node given the
/// first one's data directory. Either way the start ends before anything is started.
#[test]
fn blocksdir_is_checked_and_locked_before_anything_is_started() {
    let sandbox = Sandbox::new("blocksdir");

    let missing = sandbox.tmp.join("no-such-dir");
    let option = format!("-blocksdir={}", missing.display());
    let (run, _) = sandbox.run(&[&option]);
    run.failed_with(&format!(
        "Error: Specified blocks directory \"{}\" does not exist.\n",
        missing.display()
    ));

    // Another node's data directory, whose blocks directory that node holds the lock of.
    let other = sandbox.tmp.join("other");
    let blocks = other.join("regtest").join("blocks");
    fs::create_dir_all(&blocks).unwrap();
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(blocks.join(".lock"))
        .unwrap();
    fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
    let option = format!("-blocksdir={}", other.display());
    let (run, _) = sandbox.run(&[&option]);
    run.failed_with(&format!(
        "Error: Cannot obtain a lock on directory {}. {CLIENT} is probably already running.\n",
        blocks.display()
    ));
    drop(lock);
    assert!(!sandbox.node_started());
}

// ------------------------------------------------------------------------- wallets (LA-201 to LA-208, 10a)

impl Running {
    /// A call on `path` with the cookie: the JSON of the reply's result or error.
    fn wallet_call(&self, path: &str, method: &str, params: &str) -> String {
        let (user, password) = cookie(&self.net);
        let stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let token = encode_base64(format!("{user}:{password}").as_bytes());
        let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {token}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (_, body) = exchange(stream, request.as_bytes());
        let body = body.trim_end();
        body.strip_prefix(r#"{"result":null,"error":"#)
            .or_else(|| body.strip_prefix(r#"{"result":"#))
            .and_then(|rest| rest.strip_suffix(r#","id":1}"#))
            .map(|rest| rest.strip_suffix(r#","error":null"#).unwrap_or(rest))
            .unwrap_or_else(|| panic!("{body}"))
            .to_owned()
    }

    /// The same on `/`.
    fn root_call(&self, method: &str, params: &str) -> String {
        self.wallet_call("/", method, params)
    }

    /// The `wallet` setting of `settings.json`, without white space.
    fn wallet_setting(&self) -> Option<String> {
        let text: String = read(&self.net.join("settings.json"))
            .split_whitespace()
            .collect();
        let rest = text.split_once(r#""wallet":"#)?.1;
        Some(rest[..=rest.find(']')?].to_owned())
    }

    /// The pids of the wallet processes that were started.
    fn wallet_pids(&self) -> Vec<i32> {
        self.log()
            .split("Started rbw-walletd (pid ")
            .skip(1)
            .map(|rest| rest.split([',', ')']).next().unwrap().parse().unwrap())
            .collect()
    }

    /// Those of them that run.
    fn wallets_alive(&self) -> usize {
        let marker = format!("/{WALLET_EXAMPLE}\0");
        self.wallet_pids()
            .into_iter()
            .filter(|pid| is_process_of(*pid, marker.as_bytes()))
            .count()
    }
}

fn wallet_error(code: i32, message: &str) -> String {
    let message = message.replace('"', "\\\"");
    format!(r#"{{"code":{code},"message":"{message}"}}"#)
}

/// A client chooses the name of a wallet and the path of a file, and the launcher takes 256 KiB from a child. What does not
/// fit fails the call it came with, and nothing else (`spec/06-security.md` SE-017).
#[test]
fn a_name_that_is_too_long_ends_its_call_alone() {
    let sandbox = Sandbox::new("long-name");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    launcher.root_call("createwallet", r#"["w"]"#);
    let long = "a".repeat(140_000);
    let refused = wallet_error(-4, "The name of a wallet or the path of a file is too long");
    for (method, params) in [
        ("loadwallet", format!(r#"["{long}"]"#)),
        ("createwallet", format!(r#"["{long}"]"#)),
        ("restorewallet", format!(r#"["{long}","/none"]"#)),
        ("restorewallet", format!(r#"["r","/{long}"]"#)),
        ("backupwallet", format!(r#"["/{long}"]"#)),
    ] {
        assert_eq!(launcher.root_call(method, &params), refused, "{method}");
    }
    assert_eq!(launcher.root_call("listwallets", "[]"), r#"["w"]"#);
    launcher.stop().stopped_cleanly();
}

/// The answer to `listwalletdir` goes to the edge in one message of 16 MiB at most. More wallets than that fail the call, and
/// nothing else (`spec/06-security.md` SE-017).
#[test]
fn more_wallets_than_an_answer_holds() {
    let sandbox = Sandbox::new("many-wallets");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    // Long names, so that some thousands are enough: each byte of a name is two in the message.
    let mut deep = sandbox.net().join("wallets");
    for _ in 0..14 {
        deep.push("d".repeat(250));
    }
    fs::create_dir_all(&deep).unwrap();
    let mut file = vec![0u8; 512];
    file[..16].copy_from_slice(b"SQLite format 3\0");
    file[68..72].copy_from_slice(&[0xfa, 0xbf, 0xb5, 0xda]);
    let make = |from: usize, to: usize| {
        for n in from..to {
            let folder = deep.join(format!("{n:0>100}"));
            fs::create_dir(&folder).unwrap();
            fs::write(folder.join("wallet.dat"), &file).unwrap();
        }
    };
    make(0, 100);
    let listed = launcher.root_call("listwalletdir", "[]");
    assert_eq!(listed.matches(r#""name":"ddd"#).count(), 100);
    make(100, 2500);
    assert_eq!(
        launcher.root_call("listwalletdir", "[]"),
        wallet_error(
            -1,
            "There are too many wallets in the wallet directory to list them"
        )
    );
    assert_eq!(launcher.root_call("listwallets", "[]"), "[]");
    launcher.stop().stopped_cleanly();
}

/// A list of the wallets does not open the `.lock` beside them when they lie in the data directory itself: closing it would
/// drop the launcher's lock on the directory (`spec/07-launcher.md` LA-101).
#[test]
fn the_list_of_wallets_keeps_the_lock_of_the_data_directory() {
    let is_free = |path: &Path| {
        let file = File::options().read(true).write(true).open(path).unwrap();
        fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive).is_ok()
    };
    let sandbox = Sandbox::new("listed-lock");
    let net = sandbox.net();
    // A chain directory that is there before the first start gets no `wallets` (core:src/common/init.cpp:60-63).
    fs::remove_dir(net.join("wallets")).unwrap();
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    assert!(!net.join("wallets").exists());
    let lock = net.join(".lock");
    assert!(!is_free(&lock));
    assert_eq!(
        launcher.root_call("listwalletdir", "[]"),
        r#"{"wallets":[]}"#
    );
    assert!(!is_free(&lock), "the list dropped the lock");
    launcher.root_call("loadwallet", r#"[".lock"]"#);
    assert!(!is_free(&lock), "the load dropped the lock");
    launcher.stop().stopped_cleanly();
}

/// `createwallet`, `getnewaddress`, `listwallets`, `listwalletdir`, `unloadwallet`, `loadwallet` and the shutdown: what the
/// process is told, what `settings.json` says after each, and that a name is free once the answer is there.
#[test]
fn wallets_are_created_unloaded_loaded_and_closed_at_the_end() {
    let sandbox = Sandbox::new("wallets");
    let mut launcher = sandbox.start(&["-keypool=3", "-walletnotify=true", "-fallbackfee=0.0002"]);
    launcher.wait_ready();
    let walletdir = sandbox.net().join("wallets");
    assert_eq!(launcher.root_call("listwallets", "[]"), "[]");
    assert_eq!(launcher.wallet_pids(), []);
    assert_eq!(
        launcher.root_call("createwallet", r#"["w1"]"#),
        r#"{"name":"w1","warnings":["updated: true"]}"#
    );
    assert!(walletdir.join("w1/wallet.dat").exists());
    assert_eq!(launcher.wallet_setting(), None);
    // The command of -walletnotify is the launcher's: the process learns that there is one.
    assert_eq!(
        launcher.root_call("getnewaddress", "[]"),
        format!(r#""w1; regtest; {CLIENT}; 16; -fallbackfee=0.0002 -keypool=3 -walletnotify=1""#)
    );
    assert_eq!(
        launcher.root_call("createwallet", r#"["w2",false,false,"",false,true,true]"#),
        r#"{"name":"w2","warnings":["updated: true"]}"#
    );
    assert_eq!(launcher.wallet_setting().as_deref(), Some(r#"["w2"]"#));
    assert_eq!(launcher.root_call("listwallets", "[]"), r#"["w1","w2"]"#);
    let listed = launcher.root_call("listwalletdir", "[]");
    assert!(
        listed.contains(r#""name":"w1""#) && listed.contains(r#""name":"w2""#),
        "{listed}"
    );
    assert_eq!(launcher.wallets_alive(), 2);

    // A name that is taken: by a loaded wallet, and by one on the disk.
    let path = walletdir.join("w1").display().to_string();
    let taken = wallet_error(
        -4,
        &format!(
            "AlreadyExists: Failed to create database path '{path}'. Database already exists."
        ),
    );
    for _ in 0..2 {
        assert_eq!(launcher.root_call("createwallet", r#"["w1"]"#), taken);
    }
    assert_eq!(
        launcher.root_call("loadwallet", r#"["nowhere"]"#),
        wallet_error(
            -4,
            &format!(
                "NotFound: Failed to load database path '{}'. Path does not exist.",
                walletdir.join("nowhere").display()
            )
        )
    );
    launcher.wait_for("the processes of the calls that failed to end", |run| {
        (run.wallets_alive() == 2).then_some(())
    });

    // Unloaded and loaded again, without a pause between them.
    for _ in 0..3 {
        assert_eq!(
            launcher.wallet_call("/wallet/w2", "unloadwallet", "[null,false]"),
            "{}"
        );
        assert_eq!(launcher.wallet_setting().as_deref(), Some("[]"));
        assert_eq!(launcher.root_call("listwallets", "[]"), r#"["w1"]"#);
        assert_eq!(
            launcher.root_call("loadwallet", r#"["w2",true]"#),
            r#"{"name":"w2","warnings":["updated: true"]}"#
        );
        assert_eq!(launcher.wallet_setting().as_deref(), Some(r#"["w2"]"#));
        assert_eq!(launcher.root_call("listwallets", "[]"), r#"["w1","w2"]"#);
    }
    launcher.wait_for("the processes that were unloaded to end", |run| {
        (run.wallets_alive() == 2).then_some(())
    });
    launcher.stop().stopped_cleanly();
    assert_eq!(launcher.wallets_alive(), 0);
    let log = launcher.log();
    let lines = messages(&log);
    // Each process that ended was stopped: 2 + 2 that failed + 3 unloaded + 1 refused load.
    assert_eq!(
        lines
            .iter()
            .filter(|line| **line == "played: stopped")
            .count(),
        launcher.wallet_pids().len(),
        "{log}"
    );
    assert!(!log.contains("exited unexpectedly"), "{log}");
}

/// `restorewallet`: the process is told where Core puts the file and what Core finds wrong with the name later
/// (LA-202), and `settings.json` is as the call wants it.
#[test]
fn a_wallet_is_restored_where_its_name_says() {
    let sandbox = Sandbox::new("wallet-restore");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    let walletdir = sandbox.net().join("wallets");
    let restore = |launcher: &Running, params: &str| launcher.root_call("restorewallet", params);
    // The backup the launcher hands the process (LA-205).
    let backup = sandbox.tmp.join("home/w.bak");
    fs::write(&backup, "a backup").unwrap();
    let from = backup.display().to_string();
    assert_eq!(
        restore(&launcher, &format!(r#"["w1",{from:?}]"#)),
        r#"{"name":"w1","warnings":["updated: true"]}"#
    );
    assert!(walletdir.join("w1/wallet.dat").exists());
    assert_eq!(read(&walletdir.join("w1/restored-from")), "a backup");
    assert_eq!(launcher.wallet_setting(), None);
    assert_eq!(
        restore(&launcher, &format!(r#"["a/b",{from:?},true]"#)),
        r#"{"name":"a/b","warnings":["updated: true"]}"#
    );
    assert!(walletdir.join("a/b/wallet.dat").exists());
    assert_eq!(launcher.wallet_setting().as_deref(), Some(r#"["a/b"]"#));
    assert_eq!(launcher.root_call("listwallets", "[]"), r#"["w1","a/b"]"#);

    // The process looks for the file before it says this.
    let shown = walletdir.join("w1").display().to_string();
    assert_eq!(
        restore(&launcher, r#"["w1","/nowhere"]"#),
        wallet_error(
            -4,
            &format!("AlreadyLoaded for {shown}: Wallet \"w1\" is already loaded.")
        )
    );
    assert_eq!(
        launcher.wallet_call("/wallet/w1", "unloadwallet", "[]"),
        "{}"
    );
    assert_eq!(
        restore(&launcher, r#"["w1","/nowhere"]"#),
        wallet_error(-4, &format!("{shown} is there"))
    );
    for (name, why) in [
        ("./w", "Wallet name given as a path must be normalized"),
        (
            "../w",
            "Wallet name given as a relative path cannot begin with ./ or ../, for wallets not in the walletdir, please use an absolute path.",
        ),
    ] {
        let shown = format!("{}/{name}", walletdir.display());
        assert_eq!(
            restore(&launcher, &format!(r#"["{name}","/nowhere"]"#)),
            wallet_error(-4, &format!("BadPath for {shown}: {why}"))
        );
    }
    launcher.wait_for("the processes of the calls that failed to end", |run| {
        (run.wallets_alive() == 1).then_some(())
    });
    launcher.stop().stopped_cleanly();
    let log = launcher.log();
    assert!(!log.contains("exited unexpectedly"), "{log}");
}

/// LA-205: the launcher opens the files that `backupwallet`, `exportwatchonlywallet` and `restorewallet` name for the
/// wallet process of the call, wherever they are, and tells the process what the system said where it could not. A file
/// an export made goes when the export fails.
#[test]
fn the_launcher_opens_the_files_that_wallet_calls_name() {
    let sandbox = Sandbox::new("wallet-files");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    let outside = sandbox.tmp.join("home");
    let quoted = |path: &Path| format!("[{:?}]", path.display().to_string());
    assert_eq!(
        launcher.root_call("createwallet", r#"["w1"]"#),
        r#"{"name":"w1","warnings":["updated: true"]}"#
    );
    let call = |method: &str, params: &str| launcher.wallet_call("/wallet/w1", method, params);

    let backup = outside.join("w1.bak");
    assert_eq!(call("backupwallet", &quoted(&backup)), "null");
    assert_eq!(read(&backup), "played backup of w1");
    assert_eq!(
        fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Over what is there, which the launcher does not truncate: the process does.
    fs::write(&backup, "x".repeat(100)).unwrap();
    assert_eq!(call("backupwallet", &quoted(&backup)), "null");
    assert_eq!(read(&backup), "played backup of w1");
    // A directory, a missing one, and the wallet's own file.
    let walletdat = sandbox.net().join("wallets/w1/wallet.dat");
    for (path, said) in [
        (outside.clone(), "21 open"),
        (outside.join("none/w1.bak"), "2 open"),
        (walletdat, "16 open"),
    ] {
        assert_eq!(
            call("backupwallet", &quoted(&path)),
            wallet_error(-4, said),
            "{}",
            path.display()
        );
    }
    assert!(!outside.join("none").exists());

    let export = outside.join("w1.dat");
    assert_eq!(
        call("exportwatchonlywallet", &quoted(&export)),
        format!(r#"{{"exported_file":"{}"}}"#, export.display())
    );
    assert_eq!(read(&export), "played export");
    assert_eq!(
        call("exportwatchonlywallet", &quoted(&export)),
        wallet_error(-4, "17 status")
    );
    assert_eq!(read(&export), "played export");
    let failed = outside.join("fail.dat");
    // Gone before the client has the answer.
    assert_eq!(
        call("exportwatchonlywallet", &quoted(&failed)),
        wallet_error(-4, "the played export failed")
    );
    assert!(!failed.exists());

    let restored = sandbox.net().join("wallets");
    assert_eq!(
        launcher.root_call(
            "restorewallet",
            &format!(r#"["w2",{:?}]"#, backup.display().to_string())
        ),
        r#"{"name":"w2","warnings":["updated: true"]}"#
    );
    assert_eq!(
        read(&restored.join("w2/restored-from")),
        "played backup of w1"
    );
    // A restore that fails leaves no folder, as Core's (`core:src/wallet/wallet.cpp:525-532`): the process made it
    // before it was confined, and the launcher removes it.
    assert_eq!(
        launcher.root_call(
            "restorewallet",
            &format!(r#"["w3",{:?}]"#, outside.join("none").display().to_string())
        ),
        wallet_error(-4, "2 status")
    );
    assert!(!restored.join("w3").exists());
    // One that was there stays.
    fs::create_dir(restored.join("w4")).unwrap();
    assert_eq!(
        launcher.root_call(
            "restorewallet",
            &format!(r#"["w4",{:?}]"#, outside.join("none").display().to_string())
        ),
        wallet_error(-4, "2 status")
    );
    assert!(restored.join("w4").is_dir());
    launcher.stop().stopped_cleanly();
    let log = launcher.log();
    assert!(!log.contains("exited unexpectedly"), "{log}");
}

/// A `createwallet` or `restorewallet` that opens no wallet leaves none of the directories made for it. Core makes them
/// only once its checks have passed (`core:src/wallet/sqlite.cpp:262`, `core:src/wallet/wallet.cpp:480-509`), and a
/// restore that fails after that removes the folder it made (`:523-532`). The process makes them before it is confined
/// and cannot remove them after, so the launcher does, before the client has the answer (LA-205). What was there before
/// stays, and so does a folder that holds a wallet.
#[test]
fn a_call_that_opens_no_wallet_leaves_no_folder_made_for_it() {
    let sandbox = Sandbox::new("wallet-folders");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    let walletdir = sandbox.net().join("wallets");
    let create = |launcher: &Running, name: &str| {
        launcher.root_call("createwallet", &format!(r#"["{name}"]"#))
    };
    let refused = wallet_error(-4, "The played wallet is refused.");

    // Parameters that Core refuses before it makes anything: no folder, and no parent made on the way.
    assert_eq!(create(&launcher, "refused"), refused);
    assert!(!walletdir.join("refused").exists());
    assert_eq!(create(&launcher, "new/refused"), refused);
    assert!(!walletdir.join("new").exists());
    // As Core answers when nothing is there, and not as it answers for a folder without a wallet.
    assert_eq!(
        launcher.root_call("loadwallet", r#"["refused"]"#),
        wallet_error(
            -4,
            &format!(
                "NotFound: Failed to load database path '{}'. Path does not exist.",
                walletdir.join("refused").display()
            )
        )
    );
    // What was there before stays: the folder, and a parent.
    fs::create_dir_all(walletdir.join("old/kept-refused")).unwrap();
    assert_eq!(create(&launcher, "old/kept-refused"), refused);
    assert!(walletdir.join("old/kept-refused").is_dir());
    assert_eq!(create(&launcher, "old/new-refused"), refused);
    assert!(!walletdir.join("old/new-refused").exists());
    assert!(walletdir.join("old").is_dir());
    // A wallet made before the call failed stays, with its folder and the parents, as Core leaves them
    // (`core:src/wallet/wallet.cpp:436-441`).
    assert_eq!(
        create(&launcher, "made/half-made"),
        wallet_error(-4, "The played wallet is made but not opened.")
    );
    assert!(walletdir.join("made/half-made/wallet.dat").is_file());

    // A restore whose backup is not there fails before Core makes anything (`core:src/wallet/wallet.cpp:480-484`) ...
    let restore = |launcher: &Running, name: &str, backup: &Path| {
        let backup = backup.display().to_string();
        launcher.root_call("restorewallet", &format!(r#"["{name}",{backup:?}]"#))
    };
    let home = sandbox.tmp.join("home");
    assert_eq!(
        restore(&launcher, "r/w5", &home.join("none.bak")),
        wallet_error(-4, "2 status")
    );
    assert!(!walletdir.join("r").exists());
    // ... and one whose backup cannot be copied fails after Core has made the folder, which it removes, and not the
    // parents it made on the way (`core:src/wallet/wallet.cpp:504-513`, `:525-532`).
    assert_eq!(
        restore(&launcher, "r2/w6", &home),
        wallet_error(-4, "22 open")
    );
    assert!(!walletdir.join("r2/w6").exists());
    assert!(walletdir.join("r2").is_dir());

    // A process that ends in its call, without an answer: its folder goes once its end is seen.
    let answer = create(&launcher, "vanished");
    assert!(answer.starts_with(r#"{"code":-"#), "{answer}");
    launcher.wait_for("the folder of a process that ended", |_| {
        (!walletdir.join("vanished").exists()).then_some(())
    });

    // A call that fails while the launcher stops: the folder goes before its answer too.
    launcher.wait_for("the processes of the calls that failed to end", |run| {
        (run.wallets_alive() == 0).then_some(())
    });
    let (net, port) = (launcher.net.clone(), launcher.port);
    let client = std::thread::spawn(move || {
        let (user, password) = cookie(&net);
        let body = r#"{"method":"createwallet","params":["slow-refused"],"id":1}"#;
        post(port, Some((&user, &password)), body)
    });
    launcher.wait_for("the call to be with its process", |run| {
        run.log().contains("played: waits").then_some(())
    });
    launcher.stop().stopped_cleanly();
    let (_, body) = client.join().unwrap();
    assert!(body.contains("The played wallet is refused."), "{body}");
    assert!(!walletdir.join("slow-refused").exists());
    assert!(walletdir.join("old/kept-refused").is_dir());
    assert!(walletdir.join("made/half-made/wallet.dat").is_file());
}

/// The wallets of the startup (`core:src/wallet/load.cpp`): in order, with the warnings of Core, before the warmup
/// ends.
#[test]
fn the_wallets_of_the_startup_are_opened_in_order_before_the_warmup_ends() {
    let sandbox = Sandbox::new("wallet-start");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    for name in ["a", "b", "warned"] {
        launcher.root_call("createwallet", &format!(r#"["{name}"]"#));
    }
    launcher.root_call("loadwallet", r#"["a",true]"#);
    launcher.stop().stopped_cleanly();

    let mut launcher = sandbox.start(&[
        "-wallet=b",
        "-wallet=warned",
        "-wallet=b",
        "-wallet=gone",
        "-wallet=a",
    ]);
    launcher.wait_ready();
    assert_eq!(
        launcher.root_call("listwallets", "[]"),
        r#"["b","warned","a"]"#
    );
    assert_eq!(
        launcher.wallet_call("/wallet/warned", "getnewaddress", "[]"),
        format!(r#""warned; regtest; {CLIENT}; 16; ""#)
    );
    let run = launcher.stop();
    let gone = sandbox.net().join("wallets/gone");
    assert_eq!(
        (run.status, run.stderr),
        (
            Some(0),
            format!(
                "Warning: Ignoring duplicate -wallet b.\nWarning: Skipping -wallet path that doesn't exist. Failed to load database path '{}'. Path does not exist.\nWarning: The played wallet is warned.\n",
                gone.display()
            )
        )
    );
    let log = launcher.log();
    let lines = messages(&log);
    let at = |text: &str| lines.iter().rposition(|line| *line == text).unwrap();
    assert!(at("init message: Verifying wallet(s)…") < at("init message: Loading wallet…"));
    assert!(at("init message: Loading wallet…") < at("played: opened"));
    assert!(at("played: opened") < at("init message: Done loading"));
}

/// A wallet of the startup that cannot be opened ends the start with its text; `-disablewallet` opens none.
#[test]
fn a_wallet_of_the_startup_that_cannot_be_opened_is_an_init_error() {
    let sandbox = Sandbox::new("wallet-broken");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    for name in ["broken", "fine"] {
        launcher.root_call("createwallet", &format!(r#"["{name}"]"#));
    }
    launcher.stop().stopped_cleanly();
    let (run, log) = sandbox.run(&["-wallet=fine", "-wallet=broken"]);
    run.failed_with("Error: The played wallet is broken.\n");
    assert!(!log.contains("exited unexpectedly"), "{log}");
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        NODE_STOPPED
    );
    // Found before anything is started (`core:src/wallet/load.cpp:84-110`).
    fs::remove_file(sandbox.node_dir().join(STARTED_FILE_NAME)).unwrap();
    fs::create_dir(sandbox.net().join("wallets/empty")).unwrap();
    let (run, _) = sandbox.run(&["-wallet=empty"]);
    run.failed_with(&format!(
        "Error: Failed to load database path '{}'. Data is not in recognized format.\n",
        sandbox.net().join("wallets/empty").display()
    ));
    assert!(!sandbox.node_started());
    let mut launcher = sandbox.start(&["-wallet=broken", "-disablewallet"]);
    launcher.wait_ready();
    assert_eq!(
        launcher.root_call("listwallets", "[]"),
        wallet_error(-32601, "Method not found")
    );
    launcher.stop().stopped_cleanly();
    assert!(launcher.log().contains("Wallet disabled!\n"));
}

/// A process that ends by itself: its wallet is gone and can be loaded again, and the others go on (LA-206).
#[test]
fn a_wallet_process_that_dies_takes_its_wallet_along_and_no_other() {
    let sandbox = Sandbox::new("wallet-dies");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    for name in ["doomed", "other"] {
        launcher.root_call("createwallet", &format!(r#"["{name}"]"#));
    }
    let answer = launcher.wallet_call("/wallet/doomed", "getnewaddress", "[]");
    assert!(answer.starts_with(r#"{"code":-"#), "{answer}");
    launcher.wait_for("the wallet to be gone", |run| {
        (run.root_call("listwallets", "[]") == r#"["other"]"#).then_some(())
    });
    assert_eq!(
        launcher.wallet_call("/wallet/doomed", "getnewaddress", "[]"),
        wallet_error(-18, "Requested wallet does not exist or is not loaded")
    );
    // The edge sees the process go at its socket; the launcher logs the exit when it reaps the process, a
    // moment later.
    launcher.wait_for("the exit to be logged", |run| {
        run.log()
            .contains("rbw-walletd exited unexpectedly (exit status 7).")
            .then_some(())
    });
    assert!(
        launcher
            .wallet_call("/wallet/other", "getnewaddress", "[]")
            .starts_with(r#""other; "#)
    );
    launcher.root_call("loadwallet", r#"["doomed"]"#);
    // Killed from outside.
    let pid = *launcher.wallet_pids().last().unwrap();
    kill_process(Pid::from_raw(pid).unwrap(), Signal::KILL).unwrap();
    launcher.wait_for("the wallet to be gone again", |run| {
        (run.root_call("listwallets", "[]") == r#"["other"]"#).then_some(())
    });
    launcher.stop().stopped_cleanly();
}

/// `-walletnotify` (`core:src/wallet/wallet.cpp:1172-1199`, LA-121, LA-123): the process says what, the launcher knows
/// the wallet's name and makes the command.
#[test]
fn walletnotify_runs_on_what_a_wallet_process_says() {
    let sandbox = Sandbox::new("walletnotify");
    let dir = sandbox.data();
    let root = dir.to_str().unwrap();
    let notify = format!("-walletnotify=cd '{root}' && echo %s %b %h %w >> paid; exit 4");
    let mut launcher = sandbox.start(&[&notify]);
    launcher.wait_ready();
    launcher.root_call("createwallet", r#"["paid's"]"#);
    launcher.root_call("getnewaddress", "[]");
    let (txid, block) = ("0e".repeat(32), "0f".repeat(32));
    let mut expected = [
        format!("{txid} unconfirmed -1 paid's"),
        format!("{txid} {block} 7 paid's"),
    ];
    expected.sort_unstable();
    // The two run at once.
    launcher.wait_for("the commands", |_| {
        let text = read(&dir.join("paid"));
        let mut lines: Vec<&str> = text.lines().collect();
        lines.sort_unstable();
        (lines == expected).then_some(())
    });
    // The failure is Core's line, with the name as the shell reads it (LA-126).
    let line = format!(
        "Z [warning] runCommand error: system(cd '{root}' && echo {txid} {block} 7 'paid'\"'\"'s' >> paid; exit 4) returned 1024\n"
    );
    launcher.wait_for("the commands' failure", |run| {
        run.log().contains(&line).then_some(())
    });
    launcher.stop().stopped_cleanly();
    assert!(!dir.join("owned").exists());
}

/// A `createwallet` that is not answered when the launcher stops: the edge asks for its end, and the launcher still
/// brings `settings.json` up to date.
#[test]
fn a_call_that_opens_a_wallet_while_the_launcher_stops_is_finished() {
    let sandbox = Sandbox::new("wallet-slow");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    let (net, port) = (launcher.net.clone(), launcher.port);
    let client = std::thread::spawn(move || {
        let (user, password) = cookie(&net);
        let body =
            r#"{"method":"createwallet","params":["slow",false,false,"",false,true,true],"id":1}"#;
        post(port, Some((&user, &password)), body)
    });
    launcher.wait_for("the call to be with its process", |run| {
        run.log().contains("played: waits").then_some(())
    });
    launcher.stop().stopped_cleanly();
    let (status, body) = client.join().unwrap();
    assert_eq!(
        (status, body.as_str()),
        (
            200,
            "{\"result\":{\"name\":\"slow\",\"warnings\":[\"updated: true\"]},\"error\":null,\"id\":1}\n"
        )
    );
    assert_eq!(launcher.wallet_setting().as_deref(), Some(r#"["slow"]"#));
}

/// `-signer` (LA-121, LA-125): the launcher runs it for `rbw-util` and for the wallet processes, makes its command
/// line, and keeps what it says to itself.
#[test]
fn the_signer_is_run_for_those_who_ask() {
    let sandbox = Sandbox::new("signer");
    let dir = sandbox.data();
    let root = dir.to_str().unwrap();
    let script = sandbox.script(
        "signer",
        &format!(
            "printf '%s\\n' \"$#:$*\" >> '{root}/calls'\n\
             if [ -e '{root}/fails' ]; then echo 'went wrong' >&2; echo more >&2; exit 3; fi\n\
             case \"$*\" in\n\
             *enumerate) echo '[{{\"fingerprint\":\"c0ffee01\",\"model\":\"m\"}}]'; echo ignored;;\n\
             *) echo '{{\"address\":\"a-secret\"}}';;\n\
             esac"
        ),
    );
    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    assert_eq!(
        launcher.root_call("enumeratesigners", "[]"),
        wallet_error(-1, "Error: restart bitcoind with -signer=<cmd>")
    );
    launcher.root_call("createwallet", r#"["signer"]"#);
    assert_eq!(
        launcher.root_call("walletdisplayaddress", r#"["a"]"#),
        wallet_error(-4, "no signer")
    );
    launcher.stop().stopped_cleanly();

    // Split as Core splits it: no shell, no quotes, and an empty word is one.
    let command = format!("{}  'a \tb'", script.display());
    let mut launcher = sandbox.start(&[&format!("-signer={command}")]);
    launcher.wait_ready();
    assert_eq!(
        launcher.root_call("enumeratesigners", "[]"),
        r#"{"signers":[{"fingerprint":"c0ffee01","name":"m"}]}"#
    );
    launcher.root_call("loadwallet", r#"["signer"]"#);
    assert_eq!(
        launcher.root_call("walletdisplayaddress", r#"["a"]"#),
        r#"{"address":"a-secret"}"#
    );
    assert_eq!(
        read(&dir.join("calls")),
        "5: 'a  b' enumerate\n\
         11: 'a  b' --fingerprint c0ffee0f --chain regtest getdescriptors --account 5\n"
    );
    fs::write(dir.join("fails"), "").unwrap();
    let failed = |code, shown: &str| {
        let shown = format!("{}  'a \tb' {shown}", script.display()).replace('\t', " ");
        let message =
            format!("RunCommandParseJSON error: process({shown}) returned 3: went wrong\n");
        wallet_error(code, &message).replace('\n', "\\n")
    };
    assert_eq!(
        launcher.root_call("enumeratesigners", "[]"),
        failed(-1, "enumerate")
    );
    assert_eq!(
        launcher.root_call("walletdisplayaddress", r#"["a"]"#),
        failed(
            -4,
            "--fingerprint c0ffee0f --chain regtest getdescriptors --account 5"
        )
    );
    launcher.stop().stopped_cleanly();
    let log = launcher.log();
    for text in ["a-secret", "went wrong", "c0ffee01", "c0ffee0f"] {
        assert!(!log.contains(text), "{text}\n{log}");
    }
    // Where there is none.
    let mut launcher = sandbox.start(&["-signer=/nowhere/signer"]);
    launcher.wait_ready();
    assert_eq!(
        launcher.root_call("enumeratesigners", "[]"),
        wallet_error(-1, "execve failed: No such file or directory (2)")
    );
    launcher.stop().stopped_cleanly();
}

/// A signer that never answers: the launcher gives it half a minute when it stops. Then the processes that wait for it
/// end, and the callers are told.
#[test]
fn a_signer_that_never_ends_does_not_hold_up_the_stop() {
    let sandbox = Sandbox::new("signer-hangs");
    let dir = sandbox.data();
    let root = dir.to_str().unwrap();
    let script = sandbox.script(
        "signer",
        &format!("echo $$ >> '{root}/pids'\nexec sleep 1000"),
    );
    let mut launcher = sandbox.start(&[&format!("-signer={}", script.display())]);
    launcher.wait_ready();
    launcher.root_call("createwallet", r#"["signer"]"#);
    let clients: Vec<_> = [
        ("enumeratesigners", "[]"),
        ("walletdisplayaddress", r#"["a"]"#),
    ]
    .into_iter()
    .map(|(method, params)| {
        let (net, port) = (launcher.net.clone(), launcher.port);
        std::thread::spawn(move || {
            let (user, password) = cookie(&net);
            let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
            post(port, Some((&user, &password)), &body)
        })
    })
    .collect();
    let pids: Vec<i32> = launcher.wait_for("the signer, twice", |_| {
        let pids: Vec<i32> = read(&dir.join("pids"))
            .lines()
            .filter_map(|line| line.parse().ok())
            .collect();
        (pids.len() == 2).then_some(pids)
    });
    // Others are served meanwhile.
    assert_eq!(launcher.root_call("listwallets", "[]"), r#"["signer"]"#);
    let begun = Instant::now();
    launcher.stop().stopped_cleanly();
    let took = begun.elapsed();
    assert!(
        (Duration::from_secs(25)..Duration::from_secs(90)).contains(&took),
        "{took:?}"
    );
    for client in clients {
        let (status, body) = client.join().unwrap();
        assert_eq!(status, 500);
        assert!(
            body.contains("External signer call ended because of shutdown"),
            "{body}"
        );
    }
    for pid in pids {
        let deadline = Instant::now() + PATIENCE;
        while is_process_of(pid, b"sleep\x001000\x00") {
            assert!(Instant::now() < deadline, "the signer did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// A wallet process that cannot be started: the call fails, and nothing else does. A launcher that is killed takes its
/// wallet processes along.
#[test]
fn a_wallet_process_that_cannot_be_started_fails_the_call_alone() {
    let sandbox = Sandbox::new("wallet-none");
    let mut launcher = sandbox.start(&["-rbwwalletdbin=/nowhere/rbw-walletd"]);
    launcher.wait_ready();
    for _ in 0..2 {
        assert_eq!(
            launcher.root_call("createwallet", r#"["w"]"#),
            wallet_error(
                -4,
                "Unable to start rbw-walletd '/nowhere/rbw-walletd': No such file or directory (2)"
            )
        );
    }
    launcher.stop().stopped_cleanly();
    let quits = sandbox.script("quits", "exit 3");
    let mut launcher = sandbox.start(&[&format!("-rbwwalletdbin={}", quits.display())]);
    launcher.wait_ready();
    let answer = launcher.root_call("createwallet", r#"["w"]"#);
    assert!(
        answer.contains("rbw-walletd exited unexpectedly (exit status 3)."),
        "{answer}"
    );
    launcher.stop().stopped_cleanly();
    let (run, _) = sandbox.run(&["-norbwwalletdbin"]);
    run.failed_with("Error: -rbwwalletdbin must be the path of the rbw-walletd binary\n");

    let mut launcher = sandbox.start(&[]);
    launcher.wait_ready();
    launcher.root_call("createwallet", r#"["w"]"#);
    assert_eq!(launcher.wallets_alive(), 1);
    launcher.signal(Signal::KILL);
    let begun = Instant::now();
    while launcher.wallets_alive() > 0 {
        assert!(begun.elapsed() < PATIENCE, "a wallet outlived its launcher");
        std::thread::sleep(Duration::from_millis(20));
    }
}

// ------------------------------------------------------------- the start Core's test framework makes

/// What Core's test framework writes into `bitcoin.conf` for a node on regtest: `write_config`
/// (`core:test/functional/test_framework/util.py:520-575`), then the lines of `extra_conf`
/// (`append_config`, `:598-601`).
fn framework_conf(p2p: u16, rpc: u16, disable_autoconnect: bool, extra_conf: &[&str]) -> String {
    let mut conf = format!(
        "regtest=1\n[regtest]\nport={p2p}\nrpcport={rpc}\nrpcservertimeout=99000\nrpcdoccheck=1\nrpcthreads=2\nfallbackfee=0.0002\nserver=1\nkeypool=1\ndiscover=0\ndnsseed=0\nfixedseeds=0\nlistenonion=0\npeertimeout=999999999\nprinttoconsole=0\nnatpmp=0\nshrinkdebugfile=0\nunsafesqlitesync=1\n"
    );
    if disable_autoconnect {
        conf.push_str("connect=0\n");
    }
    let par = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(2);
    conf.push_str(&format!(
        "maxconnections=76\npar={par}\nprevoutfetchthreads=1\n"
    ));
    for option in extra_conf {
        conf.push_str(&format!("{option}\n"));
    }
    conf
}

/// The command line Core's test framework starts node `n` with, after the program:
/// `TestNode.__init__` (`core:test/functional/test_framework/test_node.py:143-183`), then what
/// `TestNode.start` adds when no `-bind` is given (`:255-261`).
fn framework_argv(
    datadir: &Path,
    n: u16,
    uses_wallet: bool,
    v2: bool,
    binds: &[String],
) -> Vec<String> {
    let mut argv = vec![
        format!("-datadir={}", datadir.display()),
        "-logtimemicros".to_owned(),
        "-debug".to_owned(),
        "-debugexclude=leveldb".to_owned(),
        "-debugexclude=rand".to_owned(),
        format!("-uacomment=testnode{n}"),
    ];
    if !uses_wallet {
        argv.push("-disablewallet".to_owned());
    }
    for logging in [
        "-logthreadnames",
        "-logsourcelocations",
        "-loglevel=trace",
        "-nologratelimit",
    ] {
        argv.push(logging.to_owned());
    }
    argv.push(format!("-v2transport={}", u8::from(v2)));
    argv.extend_from_slice(binds);
    argv
}

/// The first line of `rbw-node.conf`.
const CONF_HEADER: &str = "# The configuration of rbitcoin-node, written by the launcher at every start. Changes made here are lost.\n";

/// The lines of `rbw-node.conf` between the launcher's own four and this build's own.
fn mapped_lines(net: &Path) -> Vec<String> {
    let conf = read(&net.join("rbw-node.conf"));
    let own = format!(
        "{CONF_HEADER}datadir={}\nnetwork=regtest\nrpc=1\nhealth_listen=127.0.0.1:0\n",
        net.join("rbitcoin").display()
    );
    let mapped = conf
        .strip_prefix(&own)
        .unwrap_or_else(|| panic!("the conf does not start with the launcher's keys:\n{conf}"));
    let mut lines: Vec<String> = mapped.lines().map(str::to_owned).collect();
    let extra = lines.split_off(lines.len().checked_sub(NODE_CONF_EXTRA.len()).unwrap());
    assert_eq!(extra, NODE_CONF_EXTRA, "{conf}");
    lines
}

/// The start of Core's test framework, with exactly its `bitcoin.conf` and its command line, and its first
/// calls. The launcher stands beside the node and the edge under the name `bitcoind`, as the framework
/// finds it. The product refuses one line of it, `connect=0` (spec/07 decision D21), and is up without
/// it (`disable_autoconnect=False`, `core:test/functional/test_framework/util.py:556`); the conformance
/// build (CM-010) takes all of it.
#[test]
fn the_frameworks_default_start_is_served_but_for_connect_0_in_the_product() {
    let sandbox = Sandbox::new("framework");
    let bin = sandbox.exec.join("bin");
    let bitcoind = bin.join("bitcoind");
    fs::hard_link(LAUNCHER, &bitcoind).unwrap();
    fs::hard_link(edge_bin(), bin.join(EDGE_NAME)).unwrap();
    fs::hard_link(chain_bin(), bin.join(CHAIN.name)).unwrap();
    fs::hard_link(util_bin(), bin.join(UTIL.name)).unwrap();
    let datadir = |n: u16| sandbox.tmp.join(format!("node{n}"));
    let ports: Vec<(u16, u16, u16)> = (0..2)
        .map(|_| (free_port(), free_port(), free_port()))
        .collect();
    let start = |n: u16, conf: &str, argv: &[String]| -> Running {
        let net = datadir(n).join("regtest");
        fs::create_dir_all(&net).unwrap();
        fs::write(datadir(n).join("bitcoin.conf"), conf).unwrap();
        // An earlier node's file would give this start that node's pid.
        let _ = fs::remove_file(net.join("rbitcoin").join(STARTED_FILE_NAME));
        NodeScript::default()
            .on("getblockcount", Answer::result("0"))
            .write_to(&net.join("rbitcoin"))
            .unwrap();
        sandbox.spawn_in(net, &bitcoind, argv, ports[usize::from(n)].1)
    };
    // What the framework's options become, for node `n` with the binds a test's default gives it:
    // `bind=127.0.0.1` in the file (`bind_to_localhost_only`, test_framework.py:443-444), or the two
    // `-bind` arguments of `TestNode.start`.
    let expected = |n: u16, localhost_only: bool| -> Vec<String> {
        let (p2p, _, tor) = ports[usize::from(n)];
        let mut lines = if localhost_only {
            vec![format!("listen=127.0.0.1:{p2p}")]
        } else {
            vec![
                format!("listen=0.0.0.0:{p2p}"),
                format!("listen=127.0.0.1:{tor}=onion"),
            ]
        };
        lines.extend([
            "no_discover=1".to_owned(),
            "no_seeds=1".to_owned(),
            "max_inbound=65".to_owned(),
            "max_outbound=8".to_owned(),
            "peer_timeout=999999999".to_owned(),
            format!("ua_comment=testnode{n}"),
        ]);
        lines
    };
    // The framework's wait for the RPC server: the cookie of `<datadir>/regtest`, then `getblockcount`
    // (`core:test/functional/test_framework/test_node.py:321-375`).
    let served = |launcher: &mut Running| {
        launcher.wait_ready();
        let auth = cookie(&launcher.net);
        let (status, body) = call(launcher.port, (&auth.0, &auth.1), "getblockcount");
        assert_eq!(
            (status, body.as_str()),
            (200, "{\"result\":0,\"error\":null,\"id\":1}\n")
        );
    };

    // `connect=0`: refused before anything is started, or taken.
    let (p2p, rpc, _) = ports[0];
    let conf = framework_conf(p2p, rpc, true, &["bind=127.0.0.1"]);
    let argv = framework_argv(&datadir(0), 0, false, false, &[]);
    if let Some(text) = CONNECT_0_REFUSED {
        let mut launcher = start(0, &conf, &argv);
        launcher
            .wait_exit()
            .failed_with(&format!("Error: {text}\n"));
        let node_dir = datadir(0).join("regtest/rbitcoin");
        assert!(!node_dir.join(STARTED_FILE_NAME).exists());
    }
    let autoconnect = CONNECT_0_REFUSED.is_none();

    // Node 0 and node 1 side by side, as the framework runs them, one bound by the file and one by the
    // command line, with and without the wallet, with `-v2transport=0` and `=1`.
    let mut running = Vec::new();
    for (n, localhost_only, uses_wallet, v2) in [(0u16, true, false, false), (1, false, true, true)]
    {
        let (p2p, rpc, tor) = ports[usize::from(n)];
        let (extra_conf, binds): (&[&str], Vec<String>) = if localhost_only {
            (&["bind=127.0.0.1"], Vec::new())
        } else {
            let binds = vec![
                format!("-bind=0.0.0.0:{p2p}"),
                format!("-bind=127.0.0.1:{tor}=onion"),
            ];
            (&[], binds)
        };
        let conf = framework_conf(p2p, rpc, autoconnect, extra_conf);
        let argv = framework_argv(&datadir(n), n, uses_wallet, v2, &binds);
        let mut launcher = start(n, &conf, &argv);
        served(&mut launcher);
        assert_eq!(
            mapped_lines(&launcher.net),
            expected(n, localhost_only),
            "node {n}"
        );
        let log = launcher.log();
        // LA-026, and decision D9: what has no effect on this node is said in the log, never on stderr.
        assert!(
            log.contains("parameter interaction: -bind set -> setting -listen=1\n"),
            "{log}"
        );
        assert_eq!(
            log.contains("[warning] -v2transport=0 has no effect with rbitcoin-node\n"),
            !v2,
            "{log}"
        );
        // `fixedseeds=0` is in the file too, and the node has one switch for both.
        assert!(!log.contains("-dnsseed=0:"), "{log}");
        assert!(!log.contains("-natpmp=0 has no effect"), "{log}");
        running.push(launcher);
    }
    // The framework's stop: the `stop` call, exit status 0 and nothing on stderr
    // (`core:test/functional/test_framework/test_node.py:493-545`).
    for mut launcher in running {
        let auth = cookie(&launcher.net);
        assert_eq!(call(launcher.port, (&auth.0, &auth.1), "stop").0, 200);
        launcher.wait_exit().stopped_cleanly();
    }
    // The other two pairings, on node 0's data directory again.
    for (uses_wallet, v2) in [(false, true), (true, false)] {
        let conf = framework_conf(p2p, rpc, autoconnect, &["bind=127.0.0.1"]);
        let argv = framework_argv(&datadir(0), 0, uses_wallet, v2, &[]);
        let mut launcher = start(0, &conf, &argv);
        served(&mut launcher);
        assert_eq!(mapped_lines(&launcher.net), expected(0, true));
        launcher.stop().stopped_cleanly();
    }
    // `-connect=0` beside `-listen=1`: nobody is dialled, and the node listens (core:src/init.cpp:807-814).
    if autoconnect {
        let port = free_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let rpc = free_port();
        let args = sandbox.listening(rpc, &["-connect=0", "-listen=1", &bind]);
        let mut launcher = sandbox.spawn(Path::new(LAUNCHER), &args, rpc);
        launcher.wait_ready();
        assert_eq!(
            mapped_lines(&sandbox.net()),
            [format!("listen=127.0.0.1:{port}"), "no_seeds=1".to_owned()]
        );
        launcher.stop().stopped_cleanly();
    }
}
