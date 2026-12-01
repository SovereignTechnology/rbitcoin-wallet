//! Spawn tests of the product binary with its node: managed mode (step S10 of `docs/m0-plan.md`;
//! `spec/07-launcher.md` sections 1 and 4, LA-005 to LA-011, LA-060 to LA-072, LA-100).
//!
//! Each test starts the real `rbw-launcher` against the fake `rbitcoin-node` of `rbw-testkit`, in
//! directories of its own: the data directory with a short path under `/tmp`, because the node's unix
//! socket lives in it, and everything that is executed under the target directory, where executing is
//! certainly allowed. Where a test mirrors what Bitcoin Core's functional tests rely on, the comment
//! names the file and line in the v32.1 tree. No test uses a fixed port for anything that is bound: the
//! fixed ones are addresses the launcher only writes down, of a proxy or the Tor control port. Every wait has a deadline of
//! two minutes and says what it saw when it gives up; every launcher and every node a test started is
//! killed when the test ends, however it ends. The tests hold for root, the user in the gate's VM: none
//! relies on a permission being refused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rbw_http::{ReplyParser, ReplyProgress};
use rbw_testkit::{
    NodeScript, PINNED_NODE_VERSION, STARTED_FILE_NAME, STOP_FILE_NAME, STOPPED_FILE_NAME, TempDir,
    fake_node_binary, install_fake_node,
};
use rustix::process::{Pid, Signal, getpgid, kill_process, kill_process_group};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_rbw-launcher");
const CLIENT: &str = "rbitcoin-wallet";
/// How long anything may take before the test gives up and says what it saw.
const PATIENCE: Duration = Duration::from_secs(120);
/// The first line of `rbw-node.conf`.
const CONF_HEADER: &str = "# The configuration of rbitcoin-node, written by the launcher at every start. Changes made here are lost.\n";
/// `argv[0]` of the launcher's node shim.
const SHIM_ARG0: &str = "rbw-launcher/node-shim/";

fn read(path: &Path) -> String {
    String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .permissions()
        .mode()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The edge, built in this package as the example `rbw-launcher-edge` (S14). These tests are about the
/// node: they run the edge with `-server=0`, so that it listens nowhere and writes no cookie
/// (`tests/edge.rs` has the RPC front).
fn edge_bin() -> PathBuf {
    let test = std::env::current_exe().unwrap();
    let edge = test
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .join("examples/rbw-launcher-edge");
    assert!(
        edge.is_file(),
        "the edge is not built at {}",
        edge.display()
    );
    edge
}

/// The edge's arguments for a test that names its arguments itself.
fn edge_args() -> [String; 2] {
    [
        "-server=0".to_owned(),
        format!("-rbwedgebin={}", edge_bin().display()),
    ]
}

/// The pid the fake node noted when it started in `node_dir`.
fn node_pid(node_dir: &Path) -> Option<i32> {
    let started = fs::read_to_string(node_dir.join(STARTED_FILE_NAME)).ok()?;
    started.lines().next()?.strip_prefix("pid ")?.parse().ok()
}

/// Whether process `pid` is the node that was started with this conf file: its command line names it.
/// A pid that has been given to another process since is not it.
fn is_node_of(pid: i32, conf: &Path) -> bool {
    fs::read(format!("/proc/{pid}/cmdline"))
        .is_ok_and(|cmdline| contains(&cmdline, conf.as_os_str().as_bytes()))
}

fn signal(pid: i32, signal: Signal) {
    kill_process(Pid::from_raw(pid).unwrap(), signal).unwrap();
}

/// Kills the node of `net`, if one of this test's is still running, and waits until it is gone.
fn kill_node(net: &Path) {
    let conf = net.join("rbw-node.conf");
    let Some(pid) = node_pid(&net.join("rbitcoin")) else {
        return;
    };
    if is_node_of(pid, &conf) {
        let _ = kill_process(Pid::from_raw(pid).unwrap(), Signal::KILL);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while is_node_of(pid, &conf) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// One request on a fresh connection, the reply read with `ReplyParser`: its status and body.
fn exchange(mut stream: impl Read + Write, request: &[u8]) -> (u16, String) {
    stream.write_all(request).unwrap();
    let mut parser = ReplyParser::new(1 << 20, false);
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

fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    exchange(stream, format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
}

fn rpc(socket: &Path, method: &str) -> (u16, String) {
    let stream =
        UnixStream::connect(socket).unwrap_or_else(|e| panic!("{}: {e}", socket.display()));
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
    let request = format!(
        "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    exchange(stream, request.as_bytes())
}

/// The log lines without their timestamps (`2026-11-30T12:34:56Z `).
fn messages(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.split_once("Z ").map_or(line, |(_, message)| message))
        .collect()
}

/// What a finished launcher left behind.
#[derive(Debug)]
struct Run {
    status: Option<i32>,
    signal: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    /// A requested shutdown that completed: exit status 0 and nothing on standard error, which is what
    /// Core's framework asserts of every node it stops
    /// (`core:test/functional/test_framework/test_node.py:516-545`).
    #[track_caller]
    fn stopped_cleanly(&self) {
        assert_eq!(
            (self.status, self.stderr.as_str(), self.stdout.as_str()),
            (Some(0), "", ""),
            "{self:?}"
        );
    }

    /// An init error, or a failure while running: the text on standard error, exit status 1 (LA-008).
    #[track_caller]
    fn failed_with(&self, stderr: &str) {
        assert_eq!(
            (self.status, self.stderr.as_str(), self.stdout.as_str()),
            (Some(1), stderr, ""),
            "{self:?}"
        );
    }
}

/// A started launcher, killed with its node when the test ends however it ends.
struct Running {
    child: Child,
    /// The chain's data directory it runs on.
    net: PathBuf,
    out: PathBuf,
    err: PathBuf,
    /// The length `debug.log` had before this start.
    logged_before: usize,
    /// Whether the node of `net` is this launcher's to clean up.
    owns_node: bool,
}

impl Running {
    fn pid(&self) -> i32 {
        i32::try_from(self.child.id()).unwrap()
    }

    fn node_dir(&self) -> PathBuf {
        self.net.join("rbitcoin")
    }

    /// What this run has logged so far.
    fn log(&self) -> String {
        let log = fs::read(self.net.join("debug.log")).unwrap_or_default();
        String::from_utf8_lossy(log.get(self.logged_before..).unwrap_or_default()).into_owned()
    }

    /// Everything there is to know when something did not happen.
    fn report(&mut self) -> String {
        let node_dir = self.node_dir();
        let mut files: Vec<String> = Vec::new();
        let mut pending = vec![self.net.clone()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() && !path.is_symlink() {
                    pending.push(path.clone());
                }
                files.push(path.display().to_string());
            }
        }
        files.sort();
        format!(
            "launcher: {:?}\n--- stderr\n{}--- stdout\n{}--- debug.log\n{}--- rbw-node.conf\n{}--- node.log\n{}--- {STARTED_FILE_NAME}\n{}--- {STOPPED_FILE_NAME}\n{}--- files\n{}",
            self.child.try_wait(),
            read(&self.err),
            read(&self.out),
            self.log(),
            read(&self.net.join("rbw-node.conf")),
            read(&node_dir.join("node.log")),
            read(&node_dir.join(STARTED_FILE_NAME)),
            read(&node_dir.join(STOPPED_FILE_NAME)),
            files.join("\n")
        )
    }

    /// Polls for `probe` to give a value while the launcher runs.
    #[track_caller]
    fn wait_for<T>(&mut self, what: &str, mut probe: impl FnMut(&Self) -> Option<T>) -> T {
        let deadline = Instant::now() + PATIENCE;
        loop {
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

    /// Waits until the node is up, as the launcher logs it, and gives the pid of the node.
    #[track_caller]
    fn wait_up(&mut self) -> i32 {
        self.wait_for("the node to be up", |run| {
            run.log().contains("rbitcoin-node is up: ").then_some(())
        });
        node_pid(&self.node_dir()).unwrap_or_else(|| panic!("no node pid\n{}", self.report()))
    }

    /// Waits until the node listens on its RPC socket: it binds that after its health listener, so
    /// a node that is up need not have it yet.
    #[track_caller]
    fn wait_socket(&mut self, socket: &Path) {
        self.wait_for("the node's rpc socket", |_| {
            UnixStream::connect(socket).ok()
        });
    }

    /// The node's health address, as the node published it.
    fn health(&self) -> SocketAddr {
        read(&self.node_dir().join("run/health.addr"))
            .trim()
            .parse()
            .unwrap()
    }

    fn signal(&self, signal: Signal) {
        kill_process(Pid::from_child(&self.child), signal).unwrap();
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Waits for the launcher to end by itself.
    #[track_caller]
    fn wait_exit(&mut self) -> Run {
        let deadline = Instant::now() + PATIENCE;
        let status = loop {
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
            signal: status.signal(),
            stdout: read(&self.out),
            stderr: read(&self.err),
        }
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
        if self.owns_node {
            kill_node(&self.net);
        }
    }
}

/// The directories of one test, removed when the test ends.
struct Sandbox {
    /// Data, with a short path: `/tmp/rbw<pid>-<n>`.
    tmp: TempDir,
    /// What is executed, under the target directory.
    exec: PathBuf,
    starts: Cell<u32>,
}

impl Sandbox {
    /// A sandbox with the fake node installed in `bin/` as the release the launcher supports.
    fn new(name: &str) -> Self {
        let exec = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rbw-s10-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&exec);
        fs::create_dir_all(exec.join("bin")).unwrap();
        let sandbox = Sandbox {
            tmp: TempDir::short().unwrap(),
            // As the launcher sees its own executable in it: with every link resolved.
            exec: fs::canonicalize(&exec).unwrap(),
            starts: Cell::new(0),
        };
        fs::create_dir(sandbox.tmp.join("data")).unwrap();
        fs::create_dir(sandbox.tmp.join("home")).unwrap();
        install_fake_node(
            &fake_node_binary!().unwrap(),
            &sandbox.exec.join("bin"),
            Some(PINNED_NODE_VERSION),
        )
        .unwrap();
        sandbox
    }

    fn data(&self) -> PathBuf {
        self.tmp.join("data")
    }

    /// The chain's data directory: every test runs on regtest.
    fn net(&self) -> PathBuf {
        self.tmp.join("data/regtest")
    }

    fn node_dir(&self) -> PathBuf {
        self.net().join("rbitcoin")
    }

    fn node_bin(&self) -> PathBuf {
        self.exec.join("bin/rbitcoin-node")
    }

    /// An executable shell script in the sandbox, standing in for a node binary. A child process writes
    /// it, not this one: a file this process had open for writing can still be open in the just-forked
    /// child of another test's thread when it is executed, and executing it then fails (`ETXTBSY`).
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

    /// Starts `program` with exactly `args`, in an environment that is empty but for `HOME` and
    /// `environment`, on the chain's data directory `net`.
    fn spawn_raw(
        &self,
        program: &Path,
        args: &[&str],
        environment: &[(&str, &str)],
        net: &Path,
        owns_node: bool,
    ) -> Running {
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
            .envs(environment.iter().copied())
            .current_dir(self.tmp.path())
            .stdin(Stdio::null())
            .stdout(File::create(&out).unwrap())
            .stderr(File::create(&err).unwrap())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start {}: {e}", program.display()));
        Running {
            child,
            net: net.to_path_buf(),
            out,
            err,
            logged_before,
            owns_node,
        }
    }

    /// The arguments every test starts the launcher with: this sandbox's data directory, regtest, the
    /// log in `debug.log` only as under Core's framework
    /// (`core:test/functional/test_framework/util.py:551`), this sandbox's node binary, the edge with no
    /// listener ([`edge_args`]), and no P2P listener: the launcher would test-bind regtest's default
    /// port, which all tests share (LA-072). The tests of the listeners, at the end of this file, use
    /// [`Self::listening`] and ports of their own.
    fn arguments(&self, more: &[&str]) -> Vec<String> {
        let mut all = self.listening(&["-listen=0"]);
        all.extend(more.iter().map(|arg| (*arg).to_owned()));
        all
    }

    /// [`Self::arguments`] without `-listen=0`: for a test that says itself where the node listens.
    fn listening(&self, more: &[&str]) -> Vec<String> {
        let mut all = vec![
            format!("-datadir={}", self.data().display()),
            "-regtest".to_owned(),
            "-printtoconsole=0".to_owned(),
            format!("-rbwnodebin={}", self.node_bin().display()),
        ];
        all.extend(edge_args());
        all.extend(more.iter().map(|arg| (*arg).to_owned()));
        all
    }

    /// Starts the product with [`Self::listening`] arguments.
    fn start_listening(&self, more: &[&str]) -> Running {
        let args = self.listening(more);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.spawn_raw(Path::new(LAUNCHER), &args, &[], &self.net(), true)
    }

    /// Runs the product with [`Self::listening`] arguments to its end: for a start that fails.
    #[track_caller]
    fn run_listening(&self, more: &[&str]) -> Run {
        let args = self.listening(more);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.spawn_raw(Path::new(LAUNCHER), &args, &[], &self.net(), false)
            .wait_exit()
    }

    /// Starts the product on this sandbox's data directory.
    fn start(&self, more: &[&str]) -> Running {
        let args = self.arguments(more);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.spawn_raw(Path::new(LAUNCHER), &args, &[], &self.net(), true)
    }

    /// Runs the product on this sandbox's data directory to its end: for a start that fails. It is not
    /// trusted with a node: a node of this data directory belongs to whoever started it.
    #[track_caller]
    fn run(&self, more: &[&str]) -> Run {
        let args = self.arguments(more);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.spawn_raw(Path::new(LAUNCHER), &args, &[], &self.net(), false)
            .wait_exit()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.exec);
    }
}

// ------------------------------------------------------------------ start and stop (LA-006, LA-010, LA-067)

#[test]
fn a_start_reaches_running_and_sigterm_stops_the_node_first() {
    let sandbox = Sandbox::new("start-stop");
    let mut launcher = sandbox.start(&[]);
    let node = launcher.wait_up();
    let (net, node_dir) = (sandbox.net(), sandbox.node_dir());

    // LA-005: the pid file holds the launcher's pid, not the node's.
    assert_eq!(
        read(&net.join("bitcoind.pid")),
        format!("{}\n", launcher.pid())
    );
    assert_ne!(node, launcher.pid());
    // LA-064, LA-067: the node is alive on the health address it published, and the socket the
    // launcher names is the node's.
    let health = launcher.health();
    assert!(health.ip().is_loopback() && health.port() != 0, "{health}");
    assert_eq!(http_get(health, "/healthz"), (200, "ok\n".to_owned()));
    let socket = node_dir.join("rpc.sock");
    launcher.wait_socket(&socket);
    let (status, body) = rpc(&socket, "getblockchaininfo");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"chain\":\"regtest\""), "{body}");
    let log = launcher.log();
    let lines = messages(&log);
    // The launcher's lines about its node (the argument log names the binary too, in `-rbwnodebin`).
    let own: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| line.contains("rbitcoin-node") && !line.starts_with("Command-line arg:"))
        .collect();
    assert_eq!(
        own,
        [
            format!(
                "Using rbitcoin-node 0.9.99 at {}",
                sandbox.node_bin().display()
            ),
            format!(
                "Started rbitcoin-node (pid {node}). Its log is {}.",
                node_dir.join("node.log").display()
            ),
            format!(
                "rbitcoin-node is up: health listener {health}, RPC socket {}",
                socket.display()
            ),
        ],
        "{log}"
    );
    // LA-063, LA-065: the node's data directory is the launcher's alone, and the launcher made nothing
    // in the chain's data directory but its own files (LA-102).
    assert_eq!(mode(&node_dir), 0o40700);
    let mut made: Vec<String> = fs::read_dir(&net)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect();
    made.sort();
    assert_eq!(
        made,
        [
            ".lock",
            "bitcoind.pid",
            "blocks",
            "debug.log",
            "rbitcoin",
            "rbw-node.conf",
            "settings.json",
            "wallets"
        ]
    );
    // core:test/functional/feature_posix_fs_permissions.py:33-41: files 0600, directories 0700.
    for file in ["rbw-node.conf", "rbitcoin/node.log", "bitcoind.pid"] {
        assert_eq!(mode(&net.join(file)), 0o100600, "{file}");
    }

    // SIGTERM: the node is stopped first, with SIGTERM and nothing else, then the pid file goes, then
    // Core's last line (core:src/init.cpp:314, :432, :434; LA-010).
    launcher.stop().stopped_cleanly();
    assert_eq!(
        read(&node_dir.join(STOPPED_FILE_NAME)),
        "reason signal 15\nexit 0\n"
    );
    assert!(!net.join("bitcoind.pid").exists());
    let log = launcher.log();
    let lines = messages(&log);
    assert_eq!(
        lines[lines.len() - 4..],
        [
            "Shutdown in progress...".to_owned(),
            format!("Stopping rbitcoin-node (pid {node}): SIGTERM sent, waiting for it to exit"),
            "rbitcoin-node stopped".to_owned(),
            "Shutdown done".to_owned(),
        ],
        "{log}"
    );
    assert!(!is_node_of(node, &net.join("rbw-node.conf")));
}

#[test]
fn sigint_is_the_same_shutdown_and_the_node_only_ever_gets_sigterm() {
    let sandbox = Sandbox::new("sigint");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_up();
    // core:src/init.cpp:933: SIGINT is handled as SIGTERM is.
    launcher.signal(Signal::INT);
    launcher.wait_exit().stopped_cleanly();
    // LA-069: what reached the node is SIGTERM.
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        "reason signal 15\nexit 0\n"
    );
    assert!(launcher.log().ends_with("Shutdown done\n"));
}

/// A terminal's Ctrl-C goes to the whole foreground process group. The node is in a group of its own,
/// so it reaches the launcher alone, and the launcher stops the node its own way (LA-069).
#[test]
fn a_sigint_to_the_launchers_process_group_does_not_reach_the_node() {
    let sandbox = Sandbox::new("group");
    let args = sandbox.arguments(&[]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // The launcher leads a group of its own here, as a shell's job does, so that the signal below does
    // not reach the test itself.
    let n = sandbox.starts.get() + 1;
    sandbox.starts.set(n);
    let (out, err) = (sandbox.tmp.join("group.out"), sandbox.tmp.join("group.err"));
    let child = Command::new(LAUNCHER)
        .args(&args)
        .env_clear()
        .env("HOME", sandbox.tmp.join("home"))
        .current_dir(sandbox.tmp.path())
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(File::create(&out).unwrap())
        .stderr(File::create(&err).unwrap())
        .spawn()
        .unwrap();
    let mut launcher = Running {
        child,
        net: sandbox.net(),
        out,
        err,
        logged_before: 0,
        owns_node: true,
    };
    let node = launcher.wait_up();
    let group = |pid: i32| getpgid(Pid::from_raw(pid)).unwrap().as_raw_nonzero().get();
    assert_eq!(group(launcher.pid()), launcher.pid());
    // The node leads another group.
    assert_eq!(group(node), node);

    kill_process_group(Pid::from_child(&launcher.child), Signal::INT).unwrap();
    launcher.wait_exit().stopped_cleanly();
    // The node saw one signal, the launcher's SIGTERM; a SIGINT of its own would have been noted as 2.
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        "reason signal 15\nexit 0\n"
    );
    let log = launcher.log();
    assert!(
        log.contains(&format!(
            "Stopping rbitcoin-node (pid {node}): SIGTERM sent, waiting for it to exit"
        )),
        "{log}"
    );
}

#[test]
fn sighup_reopens_the_log_and_stops_nothing() {
    let sandbox = Sandbox::new("sighup");
    let mut launcher = sandbox.start(&[]);
    let node = launcher.wait_up();
    let net = sandbox.net();
    // The last line the running launcher logs by itself, the edge's report that the node serves (S14),
    // goes to the old file.
    launcher.wait_for("node_serving", |run| {
        run.log()
            .contains("The edge reports that the node serves\n")
            .then_some(())
    });
    // An operator moves the log away and sends SIGHUP (core:src/init.cpp:450, core:src/logging.cpp:506).
    fs::rename(net.join("debug.log"), net.join("debug.log.1")).unwrap();
    launcher.signal(Signal::HUP);
    // SIGPIPE is ignored (core:src/init.cpp:939).
    launcher.signal(Signal::PIPE);
    std::thread::sleep(Duration::from_millis(500));
    assert!(launcher.is_running(), "{}", launcher.report());
    // Nothing was passed on to the node, which would have taken SIGHUP as a request to stop.
    assert!(is_node_of(node, &net.join("rbw-node.conf")));
    assert_eq!(read(&sandbox.node_dir().join(STOPPED_FILE_NAME)), "");
    assert_eq!(http_get(launcher.health(), "/healthz").0, 200);
    assert!(net.join("bitcoind.pid").exists());

    launcher.signal(Signal::TERM);
    launcher.wait_exit().stopped_cleanly();
    // What was logged after the SIGHUP is in a new file of the old name; the moved one got none of it.
    let old = read(&net.join("debug.log.1"));
    let new = read(&net.join("debug.log"));
    assert!(old.contains("rbitcoin-node is up: "), "{old}");
    assert!(!old.contains("Shutdown"), "{old}");
    assert_eq!(
        messages(&new),
        [
            "Shutdown in progress...".to_owned(),
            format!("Stopping rbitcoin-node (pid {node}): SIGTERM sent, waiting for it to exit"),
            "rbitcoin-node stopped".to_owned(),
            "Shutdown done".to_owned(),
        ]
    );
    assert_eq!(mode(&net.join("debug.log")), 0o100600);
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        "reason signal 15\nexit 0\n"
    );
}

/// A service manager that stops a unit signals every process in it (systemd's default
/// `KillMode=control-group`), so the node can get a SIGTERM that is not the launcher's and be gone, or
/// going, when the launcher comes to stop it. Shutdown was asked for: that is no unexpected exit.
#[test]
fn a_sigterm_to_the_launcher_and_the_node_together_is_a_clean_shutdown() {
    let sandbox = Sandbox::new("together");
    let mut launcher = sandbox.start(&[]);
    let node = launcher.wait_up();
    launcher.signal(Signal::TERM);
    // The node, if it is still this one: the launcher may have stopped it already.
    if is_node_of(node, &sandbox.net().join("rbw-node.conf")) {
        let _ = kill_process(Pid::from_raw(node).unwrap(), Signal::TERM);
    }
    launcher.wait_exit().stopped_cleanly();
    assert_eq!(
        read(&sandbox.node_dir().join(STOPPED_FILE_NAME)),
        "reason signal 15\nexit 0\n"
    );
    let log = launcher.log();
    assert!(log.ends_with("Shutdown done\n"), "{log}");
    assert!(
        log.contains("rbitcoin-node stopped\n")
            || log.contains("rbitcoin-node had stopped already\n"),
        "{log}"
    );
}

// ----------------------------------------------------------------------- the conf file (LA-061, LA-062)

#[test]
fn the_node_conf_is_written_privately_and_atomically_and_is_all_the_node_gets() {
    let sandbox = Sandbox::new("conf");
    let net = sandbox.net();
    let (conf, tmp) = (net.join("rbw-node.conf"), net.join("rbw-node.conf.tmp"));
    // What an earlier run, or anybody else, left in the two places, readable by all.
    fs::create_dir_all(&net).unwrap();
    for stale in [&conf, &tmp] {
        fs::write(stale, "startup_notify=touch /tmp/owned\n").unwrap();
        fs::set_permissions(stale, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let stale_inode = fs::metadata(&conf).unwrap().ino();

    let mut launcher = sandbox.start(&[
        "-blocksonly",
        "-mempoolexpiry=10",
        "-persistmempool=0",
        "-seednode=a.example:8333",
        "-seednode=b.example",
        "-torpassword=hunter2hunter2",
        "-maxtipage=100",
    ]);
    launcher.wait_up();
    // LA-061: the launcher's keys, then each mapping under the node key of its table row, in the table's
    // order; no `rpc_socket`, because the default path fits; never a notify key (LA-071). LA-026: what
    // Core sets for the user is there too: blocks-only mode makes the mempool 5 MB and takes the relay
    // permission from whitelisted peers, and `-listen=0`, which every test here passes, turns address
    // discovery off (core:src/init.cpp:831-857).
    let node_dir = sandbox.node_dir();
    assert_eq!(
        read(&conf),
        format!(
            "{CONF_HEADER}datadir={}\nnetwork=regtest\nrpc=1\nhealth_listen=127.0.0.1:0\nblocks_only=1\nmempool_size_mb=5\nmempool_expiry=10\npersist_mempool=0\nno_discover=1\nlisten=0\nseed_node=a.example:8333\nseed_node=b.example\ntor_control_password=hunter2hunter2\nmax_tip_age=100\nnet_permission_relay=0\n",
            node_dir.display()
        )
    );
    // Mode 0600, a new file renamed into place, and no temporary file left.
    assert_eq!(mode(&conf), 0o100600);
    assert_ne!(fs::metadata(&conf).unwrap().ino(), stale_inode);
    assert!(!tmp.exists());

    // Decision D6: `--conf <file>` and nothing else on the node's command line. LA-062: nothing in its
    // environment but PATH.
    let started = read(&node_dir.join(STARTED_FILE_NAME));
    let noted: Vec<&str> = started.lines().skip(1).collect();
    assert_eq!(
        noted,
        [
            "arg --conf".to_owned(),
            format!("arg {}", conf.display()),
            "env PATH".to_owned()
        ],
        "{started}"
    );

    launcher.stop().stopped_cleanly();
    // LA-027: the one place the password is in is the conf file.
    for file in [
        "debug.log",
        "rbitcoin/node.log",
        "rbitcoin/fake-node.started",
    ] {
        let text = read(&net.join(file));
        assert!(!text.contains("hunter2"), "{file}: {text}");
    }
    assert!(read(&net.join("debug.log")).contains("Command-line arg: torpassword=****"));
}

#[test]
fn a_value_the_conf_file_cannot_hold_and_a_refused_option_never_start_the_node() {
    let sandbox = Sandbox::new("refused");
    let net = sandbox.net();
    // LA-061: a line break in a value would be a second line of the node's conf file.
    sandbox
        .run(&["-seednode=a.example\nstartup_notify=touch /tmp/owned"])
        .failed_with(
            "Error: Cannot write the configuration of rbitcoin-node 0.9.99: the value of -seednode for the key seed_node holds a line break or a NUL byte\n",
        );
    assert!(!net.join("rbw-node.conf").exists());
    assert!(!net.join("rbw-node.conf.tmp").exists());
    assert!(!sandbox.node_dir().join(STARTED_FILE_NAME).exists());
    assert!(!net.join("bitcoind.pid").exists());
    let log = read(&net.join("debug.log"));
    assert!(log.ends_with("Shutdown done\n"), "{log}");
    // The value is not shown, in the error or in the log's copy of it.
    sandbox
        .run(&["-torpassword=hunter2hunter2 "])
        .failed_with(
            "Error: Cannot write the configuration of rbitcoin-node 0.9.99: the value of -torpassword for the key tor_control_password starts or ends with white space\n",
        );
    assert!(!read(&net.join("debug.log")).contains("hunter2"));

    // LA-041: a refused option ends the start before the node's version is even asked for.
    let fresh = Sandbox::new("refused-option");
    fresh.run(&["-coinstatsindex"]).failed_with(
        "Error: -coinstatsindex=1 is not supported with rbitcoin-node: the node keeps no UTXO set to index\n",
    );
    assert!(!fresh.node_dir().exists());
    assert!(!fresh.net().join("rbw-node.conf").exists());
    assert!(!fresh.net().join("debug.log").exists());
}

// --------------------------------------------------------------------------- the node binary (LA-060)

#[test]
fn a_node_binary_that_is_missing_or_not_the_supported_release_is_refused() {
    let sandbox = Sandbox::new("binary");
    let run = |binary: &Path| {
        let datadir = format!("-datadir={}", sandbox.data().display());
        let node = format!("-rbwnodebin={}", binary.display());
        let args = [
            datadir.as_str(),
            "-regtest",
            "-printtoconsole=0",
            "-listen=0",
            &node,
        ];
        sandbox
            .spawn_raw(Path::new(LAUNCHER), &args, &[], &sandbox.net(), false)
            .wait_exit()
    };
    let missing = sandbox.exec.join("nowhere/rbitcoin-node");
    run(&missing).failed_with(&format!(
        "Error: Unable to start rbitcoin-node '{}': No such file or directory (2)\n",
        missing.display()
    ));
    // The fake as it comes, without a version file, reports a release nobody supports.
    fs::create_dir(sandbox.exec.join("other")).unwrap();
    let other = install_fake_node(
        &fake_node_binary!().unwrap(),
        &sandbox.exec.join("other"),
        None,
    )
    .unwrap();
    run(&other).failed_with("Error: rbitcoin-node 0.0.0-fake is not a supported version\n");
    // Programs that are not the node.
    let chatty = sandbox.script(
        "chatty",
        "echo 'Bitcoin Core daemon version v32.1.0 bitcoind'",
    );
    run(&chatty).failed_with(&format!(
        "Error: '{}' is not rbitcoin-node: --version did not print one line 'rbitcoin-node <version>'\n",
        chatty.display()
    ));
    let failing = sandbox.script("failing", "echo 'rbitcoin-node 0.9.99'; exit 3");
    run(&failing).failed_with(&format!(
        "Error: '{}' --version failed (exit status 3)\n",
        failing.display()
    ));
    // Nothing of the node was made by any of these, and the launcher's own files are tidy.
    assert!(!sandbox.node_dir().exists());
    assert!(!sandbox.net().join("rbw-node.conf").exists());
    assert!(!sandbox.net().join("bitcoind.pid").exists());
    // An empty or negated option is no path.
    for bad in ["-rbwnodebin=", "-norbwnodebin"] {
        let datadir = format!("-datadir={}", sandbox.data().display());
        let args = [
            datadir.as_str(),
            "-regtest",
            "-printtoconsole=0",
            "-listen=0",
            bad,
        ];
        sandbox
            .spawn_raw(Path::new(LAUNCHER), &args, &[], &sandbox.net(), false)
            .wait_exit()
            .failed_with("Error: -rbwnodebin must be the path of the rbitcoin-node binary\n");
    }
}

#[test]
fn a_node_binary_that_hangs_on_version_is_given_up_on_and_killed() {
    let sandbox = Sandbox::new("hang");
    let marker = sandbox.exec.join("hanging.pid");
    let hanging = sandbox.script(
        "hanging",
        &format!("echo $$ > '{}'\nexec sleep 600", marker.display()),
    );
    let datadir = format!("-datadir={}", sandbox.data().display());
    let node = format!("-rbwnodebin={}", hanging.display());
    let args = [
        datadir.as_str(),
        "-regtest",
        "-printtoconsole=0",
        "-listen=0",
        &node,
    ];
    let began = Instant::now();
    sandbox
        .spawn_raw(Path::new(LAUNCHER), &args, &[], &sandbox.net(), false)
        .wait_exit()
        .failed_with(&format!(
            "Error: '{}' did not answer --version in time\n",
            hanging.display()
        ));
    assert!(
        began.elapsed() >= Duration::from_secs(10),
        "{:?}",
        began.elapsed()
    );
    // The program was killed, not left behind.
    let pid: i32 = read(&marker).trim().parse().unwrap();
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    assert!(
        !contains(&cmdline, b"sleep"),
        "{:?}",
        String::from_utf8_lossy(&cmdline)
    );
}

#[test]
fn the_node_is_looked_for_beside_the_launcher_by_default() {
    let sandbox = Sandbox::new("beside");
    // The launcher under the name `bitcoind` beside the node, as an installation has them (LA-012,
    // section 2.4): a hard link, which is the launcher's file under a second name.
    let bitcoind = sandbox.exec.join("bin/bitcoind");
    fs::hard_link(LAUNCHER, &bitcoind).unwrap();
    // The edge is looked for there too (S14).
    fs::hard_link(edge_bin(), sandbox.exec.join("bin/rbw-edge")).unwrap();
    let datadir = format!("-datadir={}", sandbox.data().display());
    let args = [
        datadir.as_str(),
        "-regtest",
        "-printtoconsole=0",
        "-listen=0",
        "-server=0",
    ];
    let mut launcher = sandbox.spawn_raw(&bitcoind, &args, &[], &sandbox.net(), true);
    launcher.wait_up();
    let log = launcher.log();
    assert!(
        log.contains(&format!(
            "Using rbitcoin-node 0.9.99 at {}",
            sandbox.node_bin().display()
        )),
        "{log}"
    );
    launcher.stop().stopped_cleanly();

    // With no node there, the start fails and says where it looked.
    fs::remove_file(sandbox.node_bin()).unwrap();
    sandbox
        .spawn_raw(&bitcoind, &args, &[], &sandbox.net(), false)
        .wait_exit()
        .failed_with(&format!(
            "Error: Unable to start rbitcoin-node '{}': No such file or directory (2)\n",
            sandbox.node_bin().display()
        ));
}

#[test]
fn help_and_version_start_no_node() {
    let sandbox = Sandbox::new("help");
    for option in ["-version", "-help"] {
        let datadir = format!("-datadir={}", sandbox.data().display());
        let args = [datadir.as_str(), "-regtest", option];
        let run = sandbox
            .spawn_raw(Path::new(LAUNCHER), &args, &[], &sandbox.net(), false)
            .wait_exit();
        assert_eq!((run.status, run.stderr.as_str()), (Some(0), ""), "{run:?}");
        // core:test/functional/feature_help.py:38-50
        let first = format!(
            "{CLIENT} daemon version v{} bitcoind\n",
            env!("CARGO_PKG_VERSION")
        );
        assert!(run.stdout.starts_with(&first), "{}", run.stdout);
    }
    assert!(!sandbox.node_dir().exists());
    assert!(!sandbox.net().join("rbw-node.conf").exists());
    // The shim's name is no option (LA-028): as one it is a parse error like any other.
    sandbox.run(&["-rbw-launcher/node-shim/"]).failed_with(
        "Error: Error parsing command line arguments: Invalid parameter -rbw-launcher/node-shim/\n",
    );
}

// ------------------------------------------------------------------- node failures (LA-011, LA-066, LA-068)

#[test]
fn a_node_that_fails_at_start_is_relayed_as_an_init_error() {
    let sandbox = Sandbox::new("fail-start");
    let (net, node_dir) = (sandbox.net(), sandbox.node_dir());
    let node_log = node_dir.join("node.log");
    NodeScript {
        fail_start: Some(("Error: the store is damaged".into(), 1)),
        ..NodeScript::default()
    }
    .write_to(&node_dir)
    .unwrap();
    // LA-011: the node's `Error:` line with the prefix that says whose it is, then how the node ended.
    sandbox.run(&[]).failed_with(&format!(
        "Error: rbitcoin-node: the store is damaged\nError: rbitcoin-node exited unexpectedly (exit status 1). Its log is {}.\n",
        node_log.display()
    ));
    let log = read(&net.join("debug.log"));
    let lines = messages(&log);
    assert_eq!(
        lines[lines.len() - 4..],
        [
            "[error] rbitcoin-node: the store is damaged".to_owned(),
            format!(
                "[error] rbitcoin-node exited unexpectedly (exit status 1). Its log is {}.",
                node_log.display()
            ),
            "Shutdown in progress...".to_owned(),
            "Shutdown done".to_owned(),
        ],
        "{log}"
    );
    assert!(!net.join("bitcoind.pid").exists());

    // LA-065: a datadir of another network is the node's own error, relayed; the launcher edits
    // nothing in that directory.
    fs::remove_file(node_dir.join(NodeScript::FILE_NAME)).unwrap();
    fs::write(node_dir.join("network"), "mainnet f9beb4d9\n").unwrap();
    sandbox.run(&[]).failed_with(&format!(
        "Error: rbitcoin-node: Wrong datadir for network? stored network mainnet f9beb4d9 does not match started network regtest fabfb5da. Use a separate --datadir for each network.\nError: rbitcoin-node exited unexpectedly (exit status 1). Its log is {}.\n",
        node_log.display()
    ));
    assert_eq!(read(&node_dir.join("network")), "mainnet f9beb4d9\n");
    // What an earlier run wrote into the node's log is not relayed again: only the second error was.

    // A configuration error of the node is not an `Error:` line (it exits 2 with `error: ...`): the
    // status and the log's path are what the launcher has to say.
    fs::remove_file(node_dir.join("network")).unwrap();
    fs::write(node_dir.join(NodeScript::FILE_NAME), "not a script").unwrap();
    sandbox.run(&[]).failed_with(&format!(
        "Error: rbitcoin-node exited unexpectedly (exit status 2). Its log is {}.\n",
        node_log.display()
    ));
}

#[test]
fn a_node_that_exits_by_itself_ends_the_launcher_with_status_1() {
    let sandbox = Sandbox::new("exits");
    let node_dir = sandbox.node_dir();
    let node_log = node_dir.join("node.log");
    NodeScript {
        exit_code: 5,
        ..NodeScript::default()
    }
    .write_to(&node_dir)
    .unwrap();
    let mut launcher = sandbox.start(&[]);
    let node = launcher.wait_up();
    // The node stops on its own account, long after its start.
    fs::write(node_dir.join(STOP_FILE_NAME), "").unwrap();
    // LA-068: exit status 1, and the node is not started again.
    launcher.wait_exit().failed_with(&format!(
        "Error: rbitcoin-node exited unexpectedly (exit status 5). Its log is {}.\n",
        node_log.display()
    ));
    assert_eq!(node_pid(&node_dir), Some(node));
    let log = launcher.log();
    assert_eq!(log.matches("Started rbitcoin-node").count(), 1, "{log}");
    assert!(log.ends_with("Shutdown done\n"), "{log}");
    assert!(!log.contains("Stopping rbitcoin-node"), "{log}");
    assert!(!sandbox.net().join("bitcoind.pid").exists());
    assert_eq!(
        read(&node_dir.join(STOPPED_FILE_NAME)),
        "reason stop file\nexit 5\n"
    );

    // Even a node that ends with status 0 was not asked to.
    fs::remove_file(node_dir.join(STOP_FILE_NAME)).unwrap();
    fs::remove_file(node_dir.join(NodeScript::FILE_NAME)).unwrap();
    let mut launcher = sandbox.start(&[]);
    launcher.wait_up();
    fs::write(node_dir.join(STOP_FILE_NAME), "").unwrap();
    launcher.wait_exit().failed_with(&format!(
        "Error: rbitcoin-node exited unexpectedly (exit status 0). Its log is {}.\n",
        node_log.display()
    ));
}

#[test]
fn a_node_killed_by_a_signal_ends_the_launcher_with_status_1() {
    let sandbox = Sandbox::new("killed");
    let mut launcher = sandbox.start(&[]);
    let node = launcher.wait_up();
    assert!(is_node_of(node, &sandbox.net().join("rbw-node.conf")));
    signal(node, Signal::KILL);
    launcher.wait_exit().failed_with(&format!(
        "Error: rbitcoin-node exited unexpectedly (signal 9). Its log is {}.\n",
        sandbox.node_dir().join("node.log").display()
    ));
    assert!(!sandbox.net().join("bitcoind.pid").exists());
    assert!(launcher.log().ends_with("Shutdown done\n"));
}

// ------------------------------------------------------------------------------ stopping (LA-069)

#[test]
fn a_node_that_takes_long_to_stop_is_waited_for_and_never_killed() {
    let sandbox = Sandbox::new("slow-stop");
    let (net, node_dir) = (sandbox.net(), sandbox.node_dir());
    NodeScript {
        exit_delay: Duration::from_secs(11),
        progress: Some(br#"{"phase":"stopping"}"#.to_vec()),
        ..NodeScript::default()
    }
    .write_to(&node_dir)
    .unwrap();
    let mut launcher = sandbox.start(&[]);
    let node = launcher.wait_up();
    let asked = Instant::now();
    launcher.signal(Signal::TERM);
    launcher.wait_for("the node to note the signal", |_| {
        (read(&node_dir.join(STOPPED_FILE_NAME)) == "reason signal 15\n").then_some(())
    });
    // The launcher waits: it is there, with its pid file, while the node takes its time.
    std::thread::sleep(Duration::from_millis(1500));
    assert!(launcher.is_running(), "{}", launcher.report());
    assert!(net.join("bitcoind.pid").exists());
    assert!(is_node_of(node, &net.join("rbw-node.conf")));
    // A second SIGTERM, and a SIGINT, change nothing (LA-006).
    launcher.signal(Signal::TERM);
    launcher.signal(Signal::INT);
    std::thread::sleep(Duration::from_millis(500));
    assert!(launcher.is_running(), "{}", launcher.report());

    launcher.wait_exit().stopped_cleanly();
    assert!(
        asked.elapsed() >= Duration::from_secs(11),
        "{:?}",
        asked.elapsed()
    );
    // The node ended by itself, after its delay, having seen one signal: it was never killed.
    assert_eq!(
        read(&node_dir.join(STOPPED_FILE_NAME)),
        "reason signal 15\nexit 0\n"
    );
    // LA-069: the wait is logged with the node's /progress, and the node is signalled once.
    let log = launcher.log();
    assert_eq!(log.matches("SIGTERM sent").count(), 1, "{log}");
    let waiting: Vec<&str> = messages(&log)
        .into_iter()
        .filter(|line| line.starts_with("Still waiting for rbitcoin-node to stop ("))
        .collect();
    assert!(!waiting.is_empty(), "{log}");
    assert!(
        waiting[0].ends_with(r#" s): {"phase":"stopping"}"#),
        "{log}"
    );
    assert!(log.ends_with("Shutdown done\n"), "{log}");
    assert!(!net.join("bitcoind.pid").exists());
}

#[test]
fn the_nodes_exit_status_after_sigterm_decides_whether_the_shutdown_completed() {
    let sandbox = Sandbox::new("stop-status");
    let node_dir = sandbox.node_dir();
    NodeScript {
        exit_code: 3,
        ..NodeScript::default()
    }
    .write_to(&node_dir)
    .unwrap();
    let mut launcher = sandbox.start(&[]);
    launcher.wait_up();
    launcher.stop().failed_with(&format!(
        "Error: rbitcoin-node did not stop cleanly (exit status 3). Its log is {}.\n",
        node_dir.join("node.log").display()
    ));
    assert_eq!(
        read(&node_dir.join(STOPPED_FILE_NAME)),
        "reason signal 15\nexit 3\n"
    );
    // The launcher's own shutdown still ran to its end.
    assert!(!sandbox.net().join("bitcoind.pid").exists());
    assert!(launcher.log().ends_with("Shutdown done\n"));
}

/// A stop that is asked for while the node is not up yet is still a requested shutdown: Core exits 0
/// when it is told to stop during its start (`core:src/init.cpp:1945-1947`), and its own test relies on
/// it (`core:test/functional/feature_init.py:36-44`, `:102-110`).
#[test]
fn a_stop_during_the_start_is_a_clean_shutdown() {
    let sandbox = Sandbox::new("stop-early");
    // A node that says the right version and then never comes up, nor handles a signal.
    let stuck = sandbox.script(
        "stuck",
        "if [ \"$1\" = --version ]; then echo 'rbitcoin-node 0.9.99'; exit 0; fi\nexec sleep 600",
    );
    let datadir = format!("-datadir={}", sandbox.data().display());
    let node = format!("-rbwnodebin={}", stuck.display());
    let args = [
        datadir.as_str(),
        "-regtest",
        "-printtoconsole=0",
        "-listen=0",
        &node,
    ];
    let mut launcher = sandbox.spawn_raw(Path::new(LAUNCHER), &args, &[], &sandbox.net(), false);
    launcher.wait_for("the node to be started", |run| {
        run.log()
            .contains("Started rbitcoin-node (pid ")
            .then_some(())
    });
    launcher.signal(Signal::TERM);
    launcher.wait_exit().stopped_cleanly();
    let log = launcher.log();
    let lines = messages(&log);
    assert_eq!(
        lines[lines.len() - 5..],
        [
            "Shutdown requested. Exiting.",
            "Shutdown in progress...",
            lines[lines.len() - 3],
            "rbitcoin-node was ended by SIGTERM before it handled the signal",
            "Shutdown done",
        ],
        "{log}"
    );
    assert!(
        lines[lines.len() - 3].starts_with("Stopping rbitcoin-node (pid "),
        "{log}"
    );
    assert!(!sandbox.net().join("bitcoind.pid").exists());
}

// --------------------------------------------------------------------------------- the node's log (LA-066)

#[test]
fn the_node_log_is_appended_to_and_shrunk_by_cores_rule() {
    let sandbox = Sandbox::new("node-log");
    let node_log = sandbox.node_dir().join("node.log");
    let mut launcher = sandbox.start(&[]);
    launcher.wait_up();
    launcher.stop().stopped_cleanly();
    // The node's own lines, stdout and stderr, and none of the launcher's.
    let first = read(&node_log);
    assert!(
        first.starts_with(&format!(
            "fake rbitcoin-node: started datadir={}\n",
            sandbox.node_dir().display()
        )),
        "{first}"
    );
    assert!(
        first.ends_with("fake rbitcoin-node: stopping (signal 15)\n"),
        "{first}"
    );
    assert_eq!(mode(&node_log), 0o100600);
    // A second run appends.
    let mut launcher = sandbox.start(&[]);
    launcher.wait_up();
    launcher.stop().stopped_cleanly();
    let second = read(&node_log);
    assert!(second.starts_with(&first), "{second}");
    assert_eq!(second.matches("fake rbitcoin-node: started").count(), 2);

    // core:src/logging.cpp:519-545: over 11 MB it is cut to its last 10 MB before it is opened ...
    let big = |fill: u8| {
        let mut content = vec![fill; 11_000_001];
        content[0] = b'<';
        fs::write(&node_log, content).unwrap();
    };
    big(b'x');
    let mut launcher = sandbox.start(&[]);
    launcher.wait_up();
    launcher.stop().stopped_cleanly();
    let shrunk = fs::read(&node_log).unwrap();
    assert!(
        shrunk.len() > 10_000_000 && shrunk.len() < 10_100_000,
        "{}",
        shrunk.len()
    );
    assert!(shrunk.starts_with(b"xxxx") && shrunk.ends_with(b"stopping (signal 15)\n"));
    // ... unless -shrinkdebugfile is off, or a -debug category is on (core:src/init/common.cpp:111-117).
    for keep in ["-noshrinkdebugfile", "-debug=net"] {
        big(b'y');
        let mut launcher = sandbox.start(&[keep]);
        launcher.wait_up();
        launcher.stop().stopped_cleanly();
        let kept = fs::read(&node_log).unwrap();
        assert!(
            kept.len() > 11_000_001 && kept.starts_with(b"<yyy"),
            "{keep}: {}",
            kept.len()
        );
    }
}

// --------------------------------------------------------------------------- the socket's place (LA-063)

#[test]
fn a_long_data_directory_moves_the_socket_to_a_short_private_directory() {
    let sandbox = Sandbox::new("long-path");
    // Core's test runner makes data directories of about this depth (docs/m0-plan.md section 1, 7).
    let data = sandbox.tmp.join(format!("data-{}", "d".repeat(90)));
    let net = data.join("regtest");
    fs::create_dir(&data).unwrap();
    assert!(net.join("rbitcoin/rpc.sock").as_os_str().len() > 107);
    let runtime = sandbox.tmp.join("run");
    fs::create_dir(&runtime).unwrap();
    let datadir = format!("-datadir={}", data.display());
    let node = format!("-rbwnodebin={}", sandbox.node_bin().display());
    let [server, edge] = edge_args();
    let args = [
        datadir.as_str(),
        "-regtest",
        "-printtoconsole=0",
        "-listen=0",
        &node,
        &server,
        &edge,
    ];
    let listed = |dir: &Path| -> Vec<PathBuf> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        entries
    };
    let socket_of = |net: &Path| -> PathBuf {
        let conf = read(&net.join("rbw-node.conf"));
        let line = conf
            .lines()
            .find_map(|line| line.strip_prefix("rpc_socket="))
            .unwrap_or_else(|| panic!("no rpc_socket in {conf}"));
        PathBuf::from(line)
    };

    // With XDG_RUNTIME_DIR: a fresh directory of mode 0700 in it, named after the launcher's pid.
    let environment = [("XDG_RUNTIME_DIR", runtime.to_str().unwrap())];
    let mut launcher = sandbox.spawn_raw(Path::new(LAUNCHER), &args, &environment, &net, true);
    launcher.wait_up();
    let socket = socket_of(&net);
    let dir = socket.parent().unwrap().to_path_buf();
    assert_eq!(listed(&runtime), std::slice::from_ref(&dir));
    let name = dir.file_name().unwrap().to_str().unwrap();
    let prefix = format!("rbw-{}-", launcher.pid());
    assert!(
        name.starts_with(&prefix) && name.len() == prefix.len() + 8,
        "{name}"
    );
    assert_eq!(socket, dir.join("rpc.sock"));
    assert_eq!(mode(&dir), 0o40700);
    assert!(socket.as_os_str().len() <= 107);
    // The node listens there and nowhere in its data directory; the launcher says so.
    launcher.wait_socket(&socket);
    let (status, body) = rpc(&socket, "getblockchaininfo");
    assert_eq!(status, 200, "{body}");
    assert!(!net.join("rbitcoin/rpc.sock").exists());
    let log = launcher.log();
    assert!(
        log.contains(&format!(
            "The node's socket is {}: its data directory's path is too long for a unix socket",
            socket.display()
        )),
        "{log}"
    );
    assert!(
        log.contains(&format!("RPC socket {}\n", socket.display())),
        "{log}"
    );
    // At exit the directory is removed with the socket the node left in it.
    launcher.stop().stopped_cleanly();
    assert_eq!(listed(&runtime), Vec::<PathBuf>::new());

    // Without XDG_RUNTIME_DIR, and with one that is not an absolute path: under /tmp.
    let elsewhere: [&[(&str, &str)]; 2] = [&[], &[("XDG_RUNTIME_DIR", "run")]];
    for environment in elsewhere {
        let mut launcher = sandbox.spawn_raw(Path::new(LAUNCHER), &args, environment, &net, true);
        launcher.wait_up();
        let socket = socket_of(&net);
        let dir = socket.parent().unwrap().to_path_buf();
        assert_eq!(dir.parent(), Some(Path::new("/tmp")), "{}", dir.display());
        let name = dir.file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with(&format!("rbw-{}-", launcher.pid())),
            "{name}"
        );
        assert_eq!(mode(&dir), 0o40700);
        launcher.wait_socket(&socket);
        assert_eq!(rpc(&socket, "getblockchaininfo").0, 200);
        launcher.stop().stopped_cleanly();
        assert!(!dir.exists(), "{}", dir.display());
        assert_eq!(listed(&runtime), Vec::<PathBuf>::new());
    }
}

#[test]
fn a_node_data_directory_open_to_others_is_refused() {
    let sandbox = Sandbox::new("node-dir-mode");
    let node_dir = sandbox.node_dir();
    fs::create_dir_all(&node_dir).unwrap();
    fs::set_permissions(&node_dir, fs::Permissions::from_mode(0o755)).unwrap();
    // LA-063: the socket's directory is 0700, and the launcher edits nothing in the node's (LA-065).
    sandbox.run(&[]).failed_with(&format!(
        "Error: The node data directory '{}' has mode 0755: it must be a directory no other user can enter (0700)\n",
        node_dir.display()
    ));
    assert_eq!(mode(&node_dir), 0o40755);
    assert!(!node_dir.join(STARTED_FILE_NAME).exists());
}

// ------------------------------------------------------------------- the node's TCP RPC (LA-063, LA-072)

#[test]
fn the_nodes_tcp_rpc_port_is_test_bound_before_the_node_starts() {
    let sandbox = Sandbox::new("rpcport");
    // A port that is certainly busy: this test listens on it.
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let option = format!("-rbwnoderpcport={port}");
    // core:src/net.cpp:3436
    sandbox.run(&[&option]).failed_with(&format!(
        "Error: Unable to bind to 127.0.0.1:{port} on this computer. {CLIENT} is probably already running.\n"
    ));
    assert!(!sandbox.node_dir().join(STARTED_FILE_NAME).exists());
    // Free again, the node gets it, on loopback (LA-063).
    drop(held);
    let mut launcher = sandbox.start(&[&option]);
    launcher.wait_up();
    let conf = read(&sandbox.net().join("rbw-node.conf"));
    assert!(
        conf.contains(&format!(
            "\nrpc=1\nrpc_listen=127.0.0.1:{port}\nhealth_listen="
        )),
        "{conf}"
    );
    launcher.wait_for("the node's rpc address", |run| {
        (read(&run.node_dir().join("run/rpc.addr")) == format!("127.0.0.1:{port}\n")).then_some(())
    });
    launcher.stop().stopped_cleanly();
    // core:src/common/messages.cpp:150
    for bad in ["0", "65536", "abc", "+80", ""] {
        sandbox
            .run(&[&format!("-rbwnoderpcport={bad}")])
            .failed_with(&format!(
                "Error: Invalid port specified in -rbwnoderpcport: '{bad}'\n"
            ));
    }
}

// ------------------------------------------------------------------------ the parent-death signal (LA-070)

#[test]
fn a_node_whose_launcher_is_killed_gets_sigterm() {
    let sandbox = Sandbox::new("pdeathsig");
    let node_dir = sandbox.node_dir();
    let mut launcher = sandbox.start(&[]);
    let node = launcher.wait_up();
    // The launcher is killed outright: it sends nothing to anybody.
    launcher.child.kill().unwrap();
    let run = launcher.wait_exit();
    assert_eq!((run.status, run.signal), (None, Some(9)), "{run:?}");
    // The kernel sends the node the signal the shim asked for (PR_SET_PDEATHSIG, prctl(2)), and the
    // node stops in good order, writing its log to the last line.
    let deadline = Instant::now() + PATIENCE;
    while read(&node_dir.join(STOPPED_FILE_NAME)) != "reason signal 15\nexit 0\n" {
        assert!(
            Instant::now() < deadline,
            "the node was not signalled: {:?}, running: {}\n{}",
            read(&node_dir.join(STOPPED_FILE_NAME)),
            is_node_of(node, &sandbox.net().join("rbw-node.conf")),
            launcher.report()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        read(&node_dir.join("node.log")).ends_with("fake rbitcoin-node: stopping (signal 15)\n")
    );
}

/// The shim runs for its launcher only: started by anything else, with its name forged as `argv[0]`,
/// it executes nothing.
#[test]
fn the_node_shim_refuses_to_run_for_anyone_but_its_launcher() {
    let sandbox = Sandbox::new("shim");
    let own_pid = std::process::id().to_string();
    let node = sandbox.node_bin();
    let node = node.to_str().unwrap();
    let cases: [(&[&str], &str); 4] = [
        // The parent is who the arguments say, but it is this test, not a launcher.
        (
            &[own_pid.as_str(), node, "--version"],
            "Error: the node shim was not started by the launcher\n",
        ),
        // The parent is not who the arguments say: the launcher died before the shim looked.
        (&["1", node, "--version"], "Error: the launcher is gone\n"),
        // Arguments no launcher writes.
        (
            &[own_pid.as_str(), "rbitcoin-node", "--version"],
            "Error: the node shim was not started by the launcher\n",
        ),
        (
            &[],
            "Error: the node shim was not started by the launcher\n",
        ),
    ];
    for (args, refusal) in cases {
        let output = Command::new(LAUNCHER)
            .arg0(SHIM_ARG0)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .unwrap();
        // The fake would have printed its version on standard output had it been executed.
        assert_eq!(
            (
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).as_ref(),
                String::from_utf8_lossy(&output.stdout).as_ref()
            ),
            (Some(1), refusal, ""),
            "{args:?}"
        );
    }
}

// ------------------------------------------------------------------------------ the lock (LA-004, LA-101)

#[test]
fn a_second_launcher_fails_on_the_lock_and_starts_no_second_node() {
    let sandbox = Sandbox::new("second");
    let (net, node_dir) = (sandbox.net(), sandbox.node_dir());
    let mut first = sandbox.start(&[]);
    let node = first.wait_up();
    let conf = fs::metadata(net.join("rbw-node.conf")).unwrap();
    let started = read(&node_dir.join(STARTED_FILE_NAME));
    // core:test/functional/feature_filelock.py:32-34
    sandbox.run(&[]).failed_with(&format!(
        "Error: Cannot obtain a lock on directory {}. {CLIENT} is probably already running.\n",
        net.display()
    ));
    // Nothing of the first was touched (LA-004), and its node is the only one there ever was.
    assert!(first.is_running(), "{}", first.report());
    assert_eq!(read(&node_dir.join(STARTED_FILE_NAME)), started);
    let conf_now = fs::metadata(net.join("rbw-node.conf")).unwrap();
    assert_eq!(
        (conf_now.ino(), conf_now.mtime(), conf_now.mtime_nsec()),
        (conf.ino(), conf.mtime(), conf.mtime_nsec())
    );
    assert_eq!(
        read(&net.join("bitcoind.pid")),
        format!("{}\n", first.pid())
    );
    assert!(is_node_of(node, &net.join("rbw-node.conf")));
    assert_eq!(http_get(first.health(), "/healthz").0, 200);
    first.stop().stopped_cleanly();
}

// ------------------------------------------------------------------- the default data directory (LA-100)

#[test]
fn the_default_data_directory_follows_xdg_data_home_and_home() {
    let sandbox = Sandbox::new("default-dir");
    let node = format!("-rbwnodebin={}", sandbox.node_bin().display());
    let [server, edge] = edge_args();
    let args = [
        "-regtest",
        "-printtoconsole=0",
        "-listen=0",
        node.as_str(),
        server.as_str(),
        edge.as_str(),
    ];
    let home = sandbox.tmp.join("home");
    let xdg = sandbox.tmp.join("xdg");
    let xdg_text = xdg.to_str().unwrap();
    // Decision D15: ${XDG_DATA_HOME:-$HOME/.local/share}/rbitcoin-wallet. A relative XDG_DATA_HOME is
    // ignored. HOME is always set by `spawn_raw`.
    let cases: [(&[(&str, &str)], PathBuf); 3] = [
        (&[], home.join(".local/share/rbitcoin-wallet")),
        (&[("XDG_DATA_HOME", xdg_text)], xdg.join("rbitcoin-wallet")),
        (
            &[("XDG_DATA_HOME", "relative")],
            home.join(".local/share/rbitcoin-wallet"),
        ),
    ];
    for (environment, datadir) in cases {
        let net = datadir.join("regtest");
        let mut launcher = sandbox.spawn_raw(Path::new(LAUNCHER), &args, environment, &net, true);
        launcher.wait_up();
        let log = launcher.log();
        // core:src/init/common.cpp:126-127
        assert!(
            log.contains(&format!("Default data directory {}\n", datadir.display())),
            "{log}"
        );
        assert!(
            log.contains(&format!("Using data directory {}\n", net.display())),
            "{log}"
        );
        // The node lives in it (decision D5).
        assert!(
            read(&net.join("rbw-node.conf"))
                .contains(&format!("\ndatadir={}\n", net.join("rbitcoin").display()))
        );
        launcher.stop().stopped_cleanly();
    }
    // Never Core's.
    assert!(!home.join(".bitcoin").exists());
}

// ------------------------------------------- the options (step S22; spec/07 sections 2.1, 3 and LA-072)

/// A TCP port nothing listens on, for a listener the launcher is to test-bind a moment later. It is
/// taken from below the range the kernel hands out by itself, so that no other test's listener on a
/// port of the kernel's choosing (every fake node has one) can get it in between, and each call gives
/// another one. Where that range cannot be read or leaves no room, it is the kernel's pick, let go of
/// again.
fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let range = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap_or_default();
    let lowest_ephemeral: u16 = range
        .split_whitespace()
        .next()
        .and_then(|low| low.parse().ok())
        .unwrap_or(0);
    const FIRST: u16 = 12_000;
    if let Some(room) = lowest_ephemeral
        .checked_sub(FIRST)
        .filter(|room| *room > 2_000)
    {
        let start = u16::try_from(std::process::id() % u32::from(room)).unwrap_or(0);
        for _ in 0..room {
            let step = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let port = FIRST + (start.wrapping_add(step) % room);
            if TcpListener::bind(("0.0.0.0", port)).is_ok() {
                return port;
            }
        }
    }
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// The lines of `rbw-node.conf` after the launcher's own four.
fn mapped_lines(net: &Path) -> Vec<String> {
    let conf = read(&net.join("rbw-node.conf"));
    let own = format!(
        "{CONF_HEADER}datadir={}\nnetwork=regtest\nrpc=1\nhealth_listen=127.0.0.1:0\n",
        net.join("rbitcoin").display()
    );
    let mapped = conf
        .strip_prefix(&own)
        .unwrap_or_else(|| panic!("the conf does not start with the launcher's keys:\n{conf}"));
    mapped.lines().map(str::to_owned).collect()
}

/// An example of this package, which cargo builds with its integration tests and puts beside the test
/// binaries.
fn example(name: &str) -> PathBuf {
    let test = std::env::current_exe().unwrap();
    let binary = test
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples")
        .join(name);
    assert!(binary.is_file(), "no example at {}", binary.display());
    binary
}

#[test]
fn every_mapping_reaches_the_node_under_a_key_it_knows() {
    let sandbox = Sandbox::new("every-key");
    let net = sandbox.net();
    fs::create_dir_all(&net).unwrap();
    fs::write(net.join("ip_asn.dat"), b"not read by the launcher").unwrap();
    let (p2p, tor, white, peer) = (free_port(), free_port(), free_port(), free_port());
    let args = [
        "-assumevalid=0".to_owned(),
        "-maxmempool=50".to_owned(),
        "-minimumchainwork=0x10".to_owned(),
        "-prune=550".to_owned(),
        "-blockfilterindex=basic".to_owned(),
        "-peerblockfilters".to_owned(),
        // Relative to the chain's data directory, as in Core (core:src/init.cpp:1664-1667).
        "-asmap=ip_asn.dat".to_owned(),
        format!("-bind=127.0.0.1:{p2p}"),
        format!("-bind=127.0.0.1:{tor}=onion"),
        format!("-connect=127.0.0.1:{peer}"),
        "-externalip=1.2.3.4".to_owned(),
        "-listenonion=1".to_owned(),
        "-maxconnections=40".to_owned(),
        "-onion=127.0.0.1:9050".to_owned(),
        "-i2psam=127.0.0.1:7656".to_owned(),
        "-onlynet=ipv4".to_owned(),
        "-onlynet=onion".to_owned(),
        "-onlynet=i2p".to_owned(),
        "-proxy=127.0.0.1:9150".to_owned(),
        "-peertimeout=30".to_owned(),
        "-torcontrol=127.0.0.1:9151".to_owned(),
        format!("-whitebind=noban@127.0.0.1:{white}"),
        "-whitelist=noban,in,out@127.0.0.1".to_owned(),
        "-test=bip94".to_owned(),
        "-limitclustercount=10".to_owned(),
        "-limitclustersize=50".to_owned(),
        "-mocktime=1700000000".to_owned(),
        "-uacomment=s22".to_owned(),
        "-minrelaytxfee=0.00002".to_owned(),
        "-blockmintxfee=0.00000002".to_owned(),
        "-blockversion=4".to_owned(),
        "-testactivationheight=segwit@10".to_owned(),
    ];
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut launcher = sandbox.start_listening(&args);
    // The fake node knows the 116 keys of the pinned release and no other: it is up, so it knew them all.
    launcher.wait_up();
    // In the table's order. What Core sets for the user is there too (LA-026): -connect turns the DNS
    // seeds off, -externalip and -proxy turn address discovery off, and -bind keeps the node listening
    // although -connect and -proxy are set (core:src/init.cpp:798-849).
    assert_eq!(
        mapped_lines(&net),
        [
            "milestone=0".to_owned(),
            "mempool_size_mb=50".to_owned(),
            "min_chain_work=10".to_owned(),
            "prune_seqsigwit=1".to_owned(),
            "block_filter_index=1".to_owned(),
            format!("asmap={}", net.join("ip_asn.dat").display()),
            format!("listen=127.0.0.1:{p2p}"),
            format!("listen=127.0.0.1:{tor}=onion"),
            format!("connect=127.0.0.1:{peer}"),
            "no_discover=1".to_owned(),
            "no_seeds=1".to_owned(),
            format!("external_ip=1.2.3.4:{p2p}"),
            "listen_onion=1".to_owned(),
            "max_inbound=29".to_owned(),
            "onion=127.0.0.1:9050".to_owned(),
            "i2p_sam=127.0.0.1:7656".to_owned(),
            "i2p_accept_incoming=1".to_owned(),
            "only_net=ipv4".to_owned(),
            "only_net=onion".to_owned(),
            "only_net=i2p".to_owned(),
            "proxy=127.0.0.1:9150".to_owned(),
            "peer_timeout=30".to_owned(),
            "tor_control=127.0.0.1:9151".to_owned(),
            format!("net_permission_bind=noban@127.0.0.1:{white}"),
            "net_permission=noban,in,out@127.0.0.1/32".to_owned(),
            "test=bip94".to_owned(),
            "limit_cluster_count=10".to_owned(),
            "limit_cluster_size=50".to_owned(),
            "mock_time=1700000000".to_owned(),
            "ua_comment=s22".to_owned(),
            "min_relay_tx_fee=0.00002000".to_owned(),
            "block_min_tx_fee=0.00000002".to_owned(),
            "block_version=4".to_owned(),
            "test_activation_height=segwit@10".to_owned(),
        ]
    );
    let log = launcher.log();
    for line in [
        "parameter interaction: -bind set -> setting -listen=1\n",
        "parameter interaction: -connect or -maxconnections=0 set -> setting -dnsseed=0\n",
        "parameter interaction: -proxy set -> setting -natpmp=0\n",
        "parameter interaction: -proxy set -> setting -discover=0\n",
        "[warning] -prune=550: the node keeps the witness data of its last 288 blocks and never prunes to a size, so the target size has no effect; a node data directory that was started this way cannot be started without -prune again\n",
        "[warning] -dnsseed=0: the node's no_seeds also turns its fixed seeds off\n",
    ] {
        assert!(log.contains(line), "{line:?} is not in\n{log}");
    }
    launcher.stop().stopped_cleanly();
}

#[test]
fn the_privacy_and_network_options_are_mapped_or_refused_never_ignored() {
    // LA-041, LA-042: what the node cannot do stops the start, and says what is missing.
    let sandbox = Sandbox::new("refusals");
    let refused: [(&[&str], &str); 13] = [
        (
            &["-proxy=unix:/run/tor/socks"],
            "-proxy=unix:/run/tor/socks is not supported with rbitcoin-node: the node reaches it over TCP only, not through a unix socket",
        ),
        (
            &["-proxy=tor.example:9050"],
            "-proxy=tor.example:9050 is not supported with rbitcoin-node: the node takes an IP address here, not a host name",
        ),
        (
            &["-proxy=127.0.0.1:9050=ipv4"],
            "-proxy=127.0.0.1:9050=ipv4 is not supported with rbitcoin-node: the node has one proxy for every network and one for onion addresses; a proxy for one other network cannot be mapped",
        ),
        (
            &["-proxy=127.0.0.1:9050", "-noonion"],
            "-onion=0 is not supported with rbitcoin-node: the node sends its onion connections through its proxy and cannot keep them off it",
        ),
        (
            &["-onlynet=onion"],
            "-onlynet=onion is not supported with rbitcoin-node: the node needs -proxy or -onion to reach Tor; it does not learn a proxy from the Tor control port",
        ),
        (
            &["-noconnect"],
            "-connect=0 is not supported with rbitcoin-node: the node cannot be told to connect to nobody: it has no such switch and would still dial the peers of its peers file",
        ),
        (
            &["-addnode=1.2.3.4"],
            "-addnode=1.2.3.4 is not supported with rbitcoin-node: the node has no additive peer list; its connect list is exclusive",
        ),
        (
            &["-dns=0"],
            "-dns=0 is not supported with rbitcoin-node: the node resolves the names it is given and has no switch for it",
        ),
        (
            &["-i2psam=sam.example:7656"],
            "-i2psam=sam.example:7656 is not supported with rbitcoin-node: the node takes an IP address here, not a host name",
        ),
        (
            &["-torcontrol=tor.example"],
            "-torcontrol=tor.example is not supported with rbitcoin-node: the node takes an IP address here, not a host name",
        ),
        (
            &["-privatebroadcast"],
            "-privatebroadcast=1 is not supported with rbitcoin-node: the node has no private broadcast",
        ),
        (
            &["-zmqpubrawblock=tcp://127.0.0.1:28332"],
            "-zmqpubrawblock=tcp://127.0.0.1:28332 is not supported with rbitcoin-node: the ZMQ publisher is not built yet",
        ),
        // Manual pruning (spec/07 decision D11).
        (
            &["-prune=1"],
            "-prune=1 is not supported with rbitcoin-node: the node has no manual pruning: it has no pruneblockchain",
        ),
    ];
    for (args, text) in refused {
        sandbox
            .run_listening(args)
            .failed_with(&format!("Error: {text}\n"));
    }
    // LA-043: a value Core itself rejects is rejected with Core's text.
    let long_comment = format!("-uacomment={}", "a".repeat(256));
    let invalid: [(&[&str], &str); 12] = [
        (
            &["-bind=localhost"],
            "Cannot resolve -bind address: 'localhost'",
        ),
        (
            &["-whitebind=noban@127.0.0.1"],
            "Need to specify a port with -whitebind: '127.0.0.1'",
        ),
        (
            &["-onlynet=tor"],
            "Unknown network specified in -onlynet: 'tor'",
        ),
        (
            &["-proxy=127.0.0.1:9050="],
            "Invalid -proxy address or hostname, ends with '=': '127.0.0.1:9050='",
        ),
        (&["-port=65536"], "Invalid port specified in -port: '65536'"),
        (
            &["-maxconnections=-1"],
            "-maxconnections must be greater or equal than zero",
        ),
        (
            &["-peertimeout=0"],
            "peertimeout must be a positive integer.",
        ),
        (
            &["-prune=549"],
            "Prune configured below the minimum of 550 MiB.  Please use a higher number.",
        ),
        (
            &["-peerblockfilters"],
            "Cannot set -peerblockfilters without -blockfilterindex.",
        ),
        // core:test/functional/feature_uacomment.py:30-37
        (
            &["-uacomment=("],
            "User Agent comment (() contains unsafe characters.",
        ),
        (
            &["-uacomment=₿"],
            "User Agent comment (₿) contains unsafe characters.",
        ),
        (
            &[&long_comment],
            "Total length of network version string (275) exceeds maximum length (256). Reduce the number or size of uacomments.",
        ),
    ];
    for (args, text) in invalid {
        sandbox
            .run_listening(args)
            .failed_with(&format!("Error: {text}\n"));
    }
    // None of them started a node, wrote its conf file or left a pid file.
    assert!(!sandbox.node_dir().join(STARTED_FILE_NAME).exists());
    assert!(!sandbox.net().join("rbw-node.conf").exists());
    assert!(!sandbox.net().join("bitcoind.pid").exists());
}

#[test]
fn options_that_act_together_give_the_conf_core_would_act_on() {
    let sandbox = Sandbox::new("combined");
    let net = sandbox.net();
    let conf_of = |args: &[&str]| -> Vec<String> {
        let mut launcher = sandbox.start_listening(args);
        launcher.wait_up();
        let lines = mapped_lines(&net);
        launcher.stop().stopped_cleanly();
        lines
    };
    // -proxy with -onlynet=onion: no listener, no discovery, no DNS seeds (core:src/init.cpp:816-873).
    assert_eq!(
        conf_of(&["-proxy=127.0.0.1:9050", "-onlynet=onion"]),
        [
            "no_discover=1",
            "no_seeds=1",
            "listen=0",
            "only_net=onion",
            "proxy=127.0.0.1:9050"
        ]
    );
    // -connect: the DNS seeds off and no listener, unless -listen says otherwise (core:src/init.cpp:807-814).
    let (peer, p2p) = (free_port(), free_port());
    let (connect, bind) = (
        format!("-connect=127.0.0.1:{peer}"),
        format!("-bind=127.0.0.1:{p2p}"),
    );
    assert_eq!(
        conf_of(&[&connect]),
        [
            format!("connect=127.0.0.1:{peer}"),
            "no_discover=1".to_owned(),
            "no_seeds=1".to_owned(),
            "listen=0".to_owned(),
        ]
    );
    assert_eq!(
        conf_of(&[&connect, &bind]),
        [
            format!("listen=127.0.0.1:{p2p}"),
            format!("connect=127.0.0.1:{peer}"),
            "no_seeds=1".to_owned(),
        ]
    );
    // -maxconnections: Core's number less its 11 outbound slots (core:src/net.h:69-75).
    assert_eq!(
        conf_of(&[
            "-maxconnections=40",
            &bind,
            "-uacomment=a",
            "-uacomment=b c"
        ]),
        [
            format!("listen=127.0.0.1:{p2p}"),
            "max_inbound=29".to_owned(),
            "ua_comment=a".to_owned(),
            "ua_comment=b c".to_owned(),
        ]
    );
    // -prune=550 (spec/07 decision D11), with -txindex=1, which Core refuses beside it.
    assert_eq!(
        conf_of(&["-prune=550", "-listen=0"]),
        ["prune_seqsigwit=1", "no_discover=1", "listen=0"]
    );
    sandbox
        .run_listening(&["-prune=550", "-txindex=1"])
        .failed_with("Error: Prune mode is incompatible with -txindex.\n");
}

#[test]
fn the_default_listeners_are_cores_and_a_busy_p2p_port_fails_the_start() {
    let sandbox = Sandbox::new("listeners");
    let net = sandbox.net();
    // Decision D12: Core's bind on any address (core:src/net.cpp:3556-3569), on -port. The node makes
    // its sockets without IPV6_V6ONLY (rbitcoin:crates/rbitcoin-net/src/listen.rs:26-42), so which of
    // the two lines it can bind together is the kernel's to say; the launcher has tried (LA-072), and
    // logs what it left out.
    let port = free_port();
    let mut launcher = sandbox.start_listening(&[&format!("-port={port}")]);
    launcher.wait_up();
    let (v6, v4) = (
        format!("listen=[::]:{port}"),
        format!("listen=0.0.0.0:{port}"),
    );
    let lines = mapped_lines(&net);
    let log = launcher.log();
    let left_out =
        log.matches("No separate listener on ").count() + log.matches("Not listening on ").count();
    assert!(
        lines == [v6.clone()] || lines == [v4.clone()] || lines == [v6, v4],
        "{lines:?}\n{log}"
    );
    assert_eq!(lines.len() + left_out, 2, "{lines:?}\n{log}");
    launcher.stop().stopped_cleanly();

    // LA-072: a P2P port that is taken fails the start now, in Core's words (core:src/net.cpp:3436).
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = held.local_addr().unwrap().port();
    for option in [
        format!("-bind=127.0.0.1:{busy}"),
        format!("-bind=127.0.0.1:{busy}=onion"),
        format!("-whitebind=noban@127.0.0.1:{busy}"),
    ] {
        let started = sandbox.node_dir().join(STARTED_FILE_NAME);
        let _ = fs::remove_file(&started);
        sandbox.run_listening(&[&option]).failed_with(&format!(
            "Error: Unable to bind to 127.0.0.1:{busy} on this computer. {CLIENT} is probably already running.\n"
        ));
        assert!(!started.exists(), "{option}");
    }
    drop(held);
    let mut launcher = sandbox.start_listening(&[&format!("-bind=127.0.0.1:{busy}")]);
    launcher.wait_up();
    assert_eq!(mapped_lines(&net), [format!("listen=127.0.0.1:{busy}")]);
    launcher.stop().stopped_cleanly();
}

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

/// The start of Core's test framework, with exactly its `bitcoin.conf` and its command line. The
/// launcher stands beside the node under the name `bitcoind`, as the framework finds it.
#[test]
fn the_frameworks_default_start_is_accepted_but_for_connect_0() {
    let sandbox = Sandbox::new("framework");
    let bin = sandbox.exec.join("bin");
    let (product, with_rows) = (bin.join("bitcoind"), bin.join("bitcoind-conformance-rows"));
    fs::hard_link(LAUNCHER, &product).unwrap();
    fs::hard_link(example("conformance-rows"), &with_rows).unwrap();
    let start = |program: &Path, n: u16, conf: &str, argv: &[String]| -> Running {
        let datadir = sandbox.tmp.join(format!("node{n}"));
        fs::create_dir_all(&datadir).unwrap();
        fs::write(datadir.join("bitcoin.conf"), conf).unwrap();
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        sandbox.spawn_raw(program, &argv, &[], &datadir.join("regtest"), true)
    };
    let datadir = |n: u16| sandbox.tmp.join(format!("node{n}"));
    let ports: Vec<(u16, u16, u16)> = (0..2)
        .map(|_| (free_port(), free_port(), free_port()))
        .collect();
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
            "peer_timeout=999999999".to_owned(),
            format!("ua_comment=testnode{n}"),
        ]);
        lines
    };
    let argv_binds = |n: u16| -> Vec<String> {
        let (p2p, _, tor) = ports[usize::from(n)];
        vec![
            format!("-bind=0.0.0.0:{p2p}"),
            format!("-bind=127.0.0.1:{tor}=onion"),
        ]
    };

    // The product refuses the framework's `connect=0` (spec/07 decision D21 and section 8), and that
    // is all it refuses: without that one line (`disable_autoconnect=False`, util.py:556) it is up.
    let (p2p, rpc, _) = ports[0];
    let conf = framework_conf(p2p, rpc, true, &["bind=127.0.0.1"]);
    let argv = framework_argv(&datadir(0), 0, false, false, &[]);
    start(&product, 0, &conf, &argv).wait_exit().failed_with(
        "Error: -connect=0 is not supported with rbitcoin-node: the node cannot be told to connect to nobody: it has no such switch and would still dial the peers of its peers file\n",
    );
    assert!(
        !datadir(0)
            .join("regtest/rbitcoin")
            .join(STARTED_FILE_NAME)
            .exists()
    );
    let conf = framework_conf(p2p, rpc, false, &["bind=127.0.0.1"]);
    let mut launcher = start(&product, 0, &conf, &argv);
    launcher.wait_up();
    assert_eq!(mapped_lines(&datadir(0).join("regtest")), expected(0, true));
    launcher.stop().stopped_cleanly();

    // With the conformance row for `connect=0` (`no_seeds=1`, which `dnsseed=0` gives already) the
    // framework's own files and arguments start the node: node 0 and node 1 side by side, as the
    // framework runs them, one bound by the file and one by the command line, with and without the
    // wallet, with `-v2transport=0` and `=1`.
    let mut running = Vec::new();
    for (n, localhost_only, uses_wallet, v2) in [(0u16, true, false, false), (1, false, true, true)]
    {
        let (p2p, rpc, _) = ports[usize::from(n)];
        let (extra_conf, binds): (&[&str], Vec<String>) = if localhost_only {
            (&["bind=127.0.0.1"], Vec::new())
        } else {
            (&[], argv_binds(n))
        };
        let conf = framework_conf(p2p, rpc, true, extra_conf);
        let argv = framework_argv(&datadir(n), n, uses_wallet, v2, &binds);
        let mut launcher = start(&with_rows, n, &conf, &argv);
        launcher.wait_up();
        assert_eq!(
            mapped_lines(&datadir(n).join("regtest")),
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
        assert!(
            log.contains(
                "[warning] -dnsseed=0: the node's no_seeds also turns its fixed seeds off\n"
            ),
            "{log}"
        );
        assert!(!log.contains("-natpmp=0 has no effect"), "{log}");
        running.push(launcher);
    }
    for mut launcher in running {
        launcher.stop().stopped_cleanly();
    }
    // The other two pairings, on node 0's data directory again.
    for (uses_wallet, v2) in [(false, true), (true, false)] {
        let conf = framework_conf(p2p, rpc, true, &["bind=127.0.0.1"]);
        let argv = framework_argv(&datadir(0), 0, uses_wallet, v2, &[]);
        let mut launcher = start(&with_rows, 0, &conf, &argv);
        launcher.wait_up();
        assert_eq!(mapped_lines(&datadir(0).join("regtest")), expected(0, true));
        launcher.stop().stopped_cleanly();
    }
    // `-connect=0` beside `-listen=1`: nobody is dialled, and the node listens (core:src/init.cpp:807-814).
    let port = free_port();
    let args = sandbox.listening(&[
        "-connect=0",
        "-listen=1",
        &format!("-bind=127.0.0.1:{port}"),
    ]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut launcher = sandbox.spawn_raw(&with_rows, &args, &[], &sandbox.net(), true);
    launcher.wait_up();
    assert_eq!(
        mapped_lines(&sandbox.net()),
        [format!("listen=127.0.0.1:{port}"), "no_seeds=1".to_owned()]
    );
    launcher.stop().stopped_cleanly();
}
