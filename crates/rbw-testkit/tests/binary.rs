//! The fake `rbitcoin-node` as a process: found the way any crate's tests find it, started from a conf
//! file, asked over its socket and its health listener, and stopped by each of its stop mechanisms.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rbw_http::{ReceivedReply, ReplyParser, ReplyProgress};
use rbw_testkit::{
    Answer, FAKE_NODE_DEFAULT_VERSION, Fault, NodeScript, PINNED_NODE_VERSION, STARTED_FILE_NAME,
    STOP_FILE_NAME, STOPPED_FILE_NAME, TempDir, fake_node_binary, fake_node_example_name,
    install_fake_node, locate_fake_node,
};

/// How long anything may take before the test gives up and says what it saw.
const PATIENCE: Duration = Duration::from_secs(60);

fn binary() -> PathBuf {
    fake_node_binary!().unwrap()
}

/// A started fake node, killed when the test ends however it ends.
struct Node {
    child: Child,
    dir: PathBuf,
}

impl Node {
    /// Everything there is to know when something did not happen: the process, its output, its files.
    fn report(&mut self) -> String {
        let status = self.child.try_wait();
        let read = |name: &str| fs::read_to_string(self.dir.join(name)).unwrap_or_default();
        let mut files = Vec::new();
        let mut pending = vec![self.dir.clone()];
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
            "process: {status:?}\n--- stdout\n{}--- stderr\n{}--- files\n{}",
            read("stdout"),
            read("stderr"),
            files.join("\n")
        )
    }

    fn stderr(&self) -> String {
        fs::read_to_string(self.dir.join("stderr")).unwrap()
    }

    /// Polls for `probe` to give a value.
    #[track_caller]
    fn wait_for<T>(&mut self, what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(value) = probe() {
                return value;
            }
            if Instant::now() >= deadline {
                panic!("timed out waiting for {what}\n{}", self.report());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits for the process to end by itself.
    #[track_caller]
    fn wait_exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            if Instant::now() >= deadline {
                panic!("the node did not exit\n{}", self.report());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits for the node's RPC socket to take connections.
    #[track_caller]
    fn wait_socket(&mut self, socket: &Path) {
        self.wait_for("the rpc socket", || UnixStream::connect(socket).ok());
    }

    /// Waits for `run/<name>.addr` in `datadir` and reads it.
    #[track_caller]
    fn wait_addr(&mut self, datadir: &Path, name: &str) -> SocketAddr {
        let file = datadir.join("run").join(format!("{name}.addr"));
        self.wait_for(&format!("run/{name}.addr"), || {
            let text = fs::read_to_string(&file).ok()?;
            assert!(text.ends_with('\n'), "{text:?}");
            text.trim().parse().ok()
        })
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts `program` with `args`, a cleared environment as the launcher gives the node, and its output
/// in files under `dir`.
fn start(program: &Path, args: &[&str], dir: &Path) -> Node {
    let child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("RBW_TESTKIT_MARK", "1")
        .stdin(Stdio::null())
        .stdout(File::create(dir.join("stdout")).unwrap())
        .stderr(File::create(dir.join("stderr")).unwrap())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {}: {e}", program.display()));
    Node {
        child,
        dir: dir.to_path_buf(),
    }
}

/// Runs `program` to its end and gives its status, stdout and stderr.
fn run(program: &Path, args: &[&str]) -> (ExitStatus, String, String) {
    let dir = TempDir::new("run").unwrap();
    let mut node = start(program, args, dir.path());
    let status = node.wait_exit();
    let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap();
    (status, read("stdout"), read("stderr"))
}

/// A directory with a conf file of these lines, and the datadir the conf names.
fn with_conf(lines: &[&str]) -> (TempDir, PathBuf, PathBuf) {
    let dir = TempDir::short().unwrap();
    let datadir = dir.join("node");
    let conf = dir.join("rbw-node.conf");
    let mut text = format!("datadir={}\n", datadir.display());
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    fs::write(&conf, text).unwrap();
    (dir, conf, datadir)
}

fn start_conf(conf: &Path, dir: &TempDir) -> Node {
    start(&binary(), &["--conf", conf.to_str().unwrap()], dir.path())
}

/// One request on a fresh connection, the reply read with `ReplyParser`.
fn exchange(mut stream: impl Read + Write, request: &[u8]) -> ReceivedReply {
    stream.write_all(request).unwrap();
    let mut parser = ReplyParser::new(1 << 20, false);
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            return parser.finish().unwrap();
        }
        if let ReplyProgress::Complete { reply, .. } = parser.feed(&buf[..n]).unwrap() {
            return reply;
        }
    }
}

fn rpc_request(method: &str, authorization: Option<&str>) -> Vec<u8> {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
    let auth = authorization.map_or(String::new(), |value| format!("Authorization: {value}\r\n"));
    format!(
        "POST / HTTP/1.1\r\nContent-Length: {}\r\n{auth}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn rpc(socket: &Path, method: &str) -> ReceivedReply {
    let stream = UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    exchange(stream, &rpc_request(method, None))
}

fn http_get(addr: SocketAddr, path: &str) -> ReceivedReply {
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    exchange(stream, format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_binary_is_found_both_ways_and_says_its_version() {
    // This crate's own tests get cargo's path to the binary.
    let own = binary();
    assert_eq!(own, Path::new(env!("CARGO_BIN_EXE_rbitcoin-node")));
    // Any other crate's tests get the example they declare. This crate declares one to prove it.
    assert_eq!(
        fake_node_example_name("rbw-testkit"),
        "rbw-testkit-fake-node"
    );
    let example = locate_fake_node(None, "rbw-testkit").unwrap();
    assert_ne!(example, own);
    assert!(
        example.ends_with("examples/rbw-testkit-fake-node"),
        "{example:?}"
    );
    // A crate that declared none is told what to add.
    let error = locate_fake_node(None, "rbw-nowhere").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
    assert!(
        error
            .to_string()
            .contains("examples/rbw-nowhere-fake-node.rs"),
        "{error}"
    );

    let expected = format!("rbitcoin-node {FAKE_NODE_DEFAULT_VERSION}\n");
    for program in [&own, &example] {
        for flag in ["--version", "-V"] {
            let (status, stdout, stderr) = run(program, &[flag]);
            assert_eq!(status.code(), Some(0), "{program:?} {flag}: {stderr}");
            assert_eq!(stdout, expected, "{program:?} {flag}");
            assert_eq!(stderr, "", "{program:?} {flag}");
        }
        // Installed under the node's name, with the version a test wants it to claim.
        let dir = TempDir::new("install").unwrap();
        let installed = install_fake_node(program, dir.path(), Some(PINNED_NODE_VERSION)).unwrap();
        assert_eq!(installed, dir.join("rbitcoin-node"));
        let (status, stdout, stderr) = run(&installed, &["--version"]);
        assert_eq!(status.code(), Some(0), "{stderr}");
        assert_eq!(stdout, "rbitcoin-node 0.9.99\n");
        // Without a version file it stays the version no launcher accepts.
        let dir = TempDir::new("install").unwrap();
        let installed = install_fake_node(program, dir.path(), None).unwrap();
        assert_eq!(run(&installed, &["--version"]).1, expected);
    }
}

#[test]
fn a_bad_command_line_or_conf_file_fails_as_the_node_does() {
    let program = binary();
    let fails = |args: &[&str], line: &str| {
        let (status, stdout, stderr) = run(&program, args);
        assert_eq!(status.code(), Some(2), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}");
        assert_eq!(stderr, format!("{line}\n"), "{args:?}");
    };
    fails(&[], "error: the fake rbitcoin-node needs --conf FILE");
    fails(
        &["--datadir", "/nowhere"],
        "error: unknown argument `--datadir`",
    );
    fails(
        &["rbw-node.conf"],
        "error: unknown argument `rbw-node.conf`",
    );
    fails(&["--conf"], "error: --conf requires a path");
    fails(&["--conf="], "error: --conf requires a path");

    let dir = TempDir::new("conf").unwrap();
    let conf = dir.join("rbw-node.conf");
    let at = conf.to_str().unwrap();
    let missing = dir.join("missing.conf");
    let (status, _, stderr) = run(&program, &["--conf", missing.to_str().unwrap()]);
    assert_eq!(status.code(), Some(2));
    assert!(
        stderr.starts_with(&format!(
            "error: configuration error: read conf {}: ",
            missing.display()
        )),
        "{stderr}"
    );

    let datadir = dir.join("node");
    let cases = [
        (
            "no_such_key=1",
            format!("conf {at}:3: unknown key `no_such_key`"),
        ),
        (
            "RpcUser=x",
            format!(
                "conf {at}:3: rpcuser/rpcpassword removed; unix socket --rpc, Bearer {{datadir}}/rpc.token, or Core cookie --rpc-cookie-file"
            ),
        ),
        (
            "rpc=maybe",
            format!("conf {at}:3: conf rpc: expected 0|1|true|false (got `maybe`)"),
        ),
        (
            "network=moon",
            format!("conf {at}:3: conf network: unknown network `moon`"),
        ),
        (
            "rpc_socket=",
            format!("conf {at}:3: conf rpc_socket requires a path"),
        ),
        ("rpc", format!("conf {at}:3: expected key=value")),
        ("mainnet", format!("conf {at}:3: expected key=value")),
    ];
    for (line, message) in cases {
        // Line 1 is a comment and line 2 the datadir, so the bad line is line 3.
        fs::write(
            &conf,
            format!("# made by a test\ndatadir={}\n{line}\n", datadir.display()),
        )
        .unwrap();
        fails(
            &["--conf", at],
            &format!("error: configuration error: {message}"),
        );
        let joined = format!("--conf={at}");
        fails(
            &[joined.as_str()],
            &format!("error: configuration error: {message}"),
        );
    }
    // Nothing was created for a conf file that was refused.
    assert!(!datadir.exists());

    fs::write(&conf, "rpc=1\n").unwrap();
    fails(
        &["--conf", at],
        "error: configuration error: the fake rbitcoin-node needs datadir=",
    );
}

#[test]
fn it_starts_from_a_conf_file_serves_and_stops_on_the_stop_rpc() {
    // Comments, blank lines, spaces around `=`, keys in any case and with hyphens, keys the fake
    // only knows by name, and a bare network name are all the node's conf syntax.
    let (dir, conf, datadir) = with_conf(&[
        "# comment",
        "; another",
        "",
        "regtest",
        "  RPC = on  ",
        "health-listen=127.0.0.1:0",
        "max_outbound=8",
        "log_level=debug",
        "no_seeds=1",
    ]);
    let mut node = start_conf(&conf, &dir);

    // The health listener is published and answers.
    let health = node.wait_addr(&datadir, "health");
    assert!(health.ip().is_loopback());
    let reply = http_get(health, "/healthz");
    assert_eq!((reply.status, reply.body.as_slice()), (200, &b"ok\n"[..]));
    assert_eq!(http_get(health, "/readyz").status, 200);

    // One call on the socket: the chain the conf file named.
    let socket = datadir.join("rpc.sock");
    node.wait_socket(&socket);
    let reply = rpc(&socket, "getblockchaininfo");
    assert_eq!(reply.status, 200);
    assert_eq!(
        String::from_utf8(reply.body).unwrap(),
        "{\"jsonrpc\":\"2.0\",\"result\":{\"blocks\":0,\"chain\":\"regtest\",\"headers\":0,\"initialblockdownload\":false},\"id\":1}\n"
    );
    let reply = rpc(&socket, "getblockcount");
    assert!(
        String::from_utf8(reply.body)
            .unwrap()
            .contains("\"code\":-32601")
    );

    // What the node leaves in its datadir.
    assert_eq!(mode(&datadir), 0o700);
    assert!(datadir.join("store").is_dir());
    assert!(datadir.join("mempool").is_dir());
    assert_eq!(mode(&datadir.join(".lock")), 0o600);
    assert_eq!(
        fs::read_to_string(datadir.join("network")).unwrap(),
        "regtest fabfb5da\n"
    );
    assert_eq!(mode(&socket), 0o600);
    let token = fs::read_to_string(datadir.join("rpc.token")).unwrap();
    assert_eq!(token.len(), 64, "{token}");
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(mode(&datadir.join("rpc.token")), 0o600);
    // No TCP RPC was asked for.
    assert!(!datadir.join("run/rpc.addr").exists());

    // What it was started with: its arguments, and the names of the environment it got.
    let started = fs::read_to_string(datadir.join(STARTED_FILE_NAME)).unwrap();
    let lines: Vec<&str> = started.lines().collect();
    assert_eq!(lines[0], format!("pid {}", node.child.id()));
    let conf_arg = format!("arg {}", conf.display());
    assert_eq!(
        lines[1..],
        [
            "arg --conf",
            conf_arg.as_str(),
            "env PATH",
            "env RBW_TESTKIT_MARK"
        ]
    );

    // The stop RPC: the node's reply, then an orderly exit with status 0.
    let reply = rpc(&socket, "stop");
    assert_eq!(
        reply.body,
        b"{\"jsonrpc\":\"2.0\",\"result\":\"rbitcoin stopping\",\"id\":1}\n"
    );
    let status = node.wait_exit();
    assert_eq!(status.code(), Some(0), "{}", node.report());
    assert_eq!(
        node.stderr(),
        format!(
            "fake rbitcoin-node: started datadir={}\nfake rbitcoin-node: rpc listening\nfake rbitcoin-node: stopping (rpc stop)\n",
            datadir.display()
        )
    );

    // Like the node, it leaves its socket file, and nobody listens there or on the health port.
    assert!(socket.exists());
    let error = UnixStream::connect(&socket).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error:?}");
    assert!(TcpStream::connect(health).is_err());

    // The same datadir starts again: the lock is free, the marker matches, the token is kept.
    let mut again = start_conf(&conf, &dir);
    again.wait_socket(&socket);
    assert_eq!(
        fs::read_to_string(datadir.join("rpc.token")).unwrap(),
        token
    );
    assert_eq!(rpc(&socket, "stop").status, 200);
    assert_eq!(again.wait_exit().code(), Some(0));
}

#[test]
fn a_script_sets_answers_faults_health_and_how_it_exits_on_the_stop_file() {
    let (dir, conf, datadir) = with_conf(&["network=signet", "rpc=1", "health_listen=127.0.0.1:0"]);
    let script = NodeScript {
        exit_delay: Duration::from_millis(400),
        exit_code: 7,
        not_ready: Some("catch-up".into()),
        progress: Some(br#"{"finished":null,"phase":"catch-up","stage":null}"#.to_vec()),
        ..NodeScript::default()
    }
    .on("getblockcount", Answer::result("  42 "))
    .on("getdifficulty", Answer::result("1"))
    .on("getdifficulty", Answer::result("2"))
    .on("getbestblockhash", Answer::error(-5, "no \"tip\""))
    .on(
        "slow",
        Answer::Fault(Fault::Delay(Duration::from_millis(100))),
    )
    .inject(Fault::WorkQueueFull, 1);
    // The test writes the script before the node's first start, into a datadir that is not there yet.
    script.write_to(&datadir).unwrap();
    assert_eq!(NodeScript::read_from(&datadir).unwrap(), script);

    let mut node = start_conf(&conf, &dir);
    let health = node.wait_addr(&datadir, "health");
    let socket = datadir.join("rpc.sock");
    node.wait_socket(&socket);

    // The injected fault takes the first request, then the canned bytes come back as written.
    let reply = rpc(&socket, "getblockcount");
    assert_eq!(
        (reply.status, reply.body.as_slice()),
        (503, &b"Work queue depth exceeded\n"[..])
    );
    let reply = rpc(&socket, "getblockcount");
    assert_eq!(
        reply.body,
        b"{\"jsonrpc\":\"2.0\",\"result\":  42 ,\"id\":1}\n"
    );
    let reply = rpc(&socket, "getbestblockhash");
    assert_eq!(
        reply.body,
        b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-5,\"message\":\"no \\\"tip\\\"\"},\"id\":1}\n"
    );
    // One answer after the other, and the last from then on.
    for difficulty in ["1", "2", "2"] {
        assert_eq!(
            String::from_utf8(rpc(&socket, "getdifficulty").body).unwrap(),
            format!("{{\"jsonrpc\":\"2.0\",\"result\":{difficulty},\"id\":1}}\n")
        );
    }
    let start = Instant::now();
    assert_eq!(rpc(&socket, "slow").status, 200);
    assert!(start.elapsed() >= Duration::from_millis(100));
    let reply = rpc(&socket, "getblockchaininfo");
    assert!(
        String::from_utf8(reply.body)
            .unwrap()
            .contains("\"chain\":\"signet\"")
    );
    assert_eq!(
        fs::read_to_string(datadir.join("network")).unwrap(),
        "signet 0a03cf40\n"
    );

    let reply = http_get(health, "/readyz");
    assert_eq!(
        (reply.status, reply.body.as_slice()),
        (503, &b"not ready: catch-up\n"[..])
    );
    assert_eq!(
        http_get(health, "/progress").body,
        br#"{"finished":null,"phase":"catch-up","stage":null}"#
    );
    assert_eq!(http_get(health, "/healthz").status, 200);

    // The stop file: the node takes the time the script gives it, serving meanwhile, and exits with
    // the script's status.
    let asked = Instant::now();
    fs::write(datadir.join(STOP_FILE_NAME), b"").unwrap();
    let status = node.wait_exit();
    assert_eq!(status.code(), Some(7), "{}", node.report());
    assert!(
        asked.elapsed() >= Duration::from_millis(400),
        "{:?}",
        asked.elapsed()
    );
    assert!(
        node.stderr()
            .ends_with("fake rbitcoin-node: stopping (stop file)\n"),
        "{}",
        node.stderr()
    );
}

#[test]
fn a_script_makes_it_fail_at_start() {
    let (dir, conf, datadir) = with_conf(&["rpc=1", "health_listen=127.0.0.1:0"]);
    NodeScript {
        fail_start: Some(("Error: the store is damaged".into(), 1)),
        ..NodeScript::default()
    }
    .write_to(&datadir)
    .unwrap();
    let mut node = start_conf(&conf, &dir);
    let status = node.wait_exit();
    assert_eq!(status.code(), Some(1), "{}", node.report());
    assert!(
        node.stderr().ends_with("Error: the store is damaged\n"),
        "{}",
        node.stderr()
    );
    // It got as far as the node gets before it opens its store: the health listener was published,
    // the lock and the marker are there; no RPC ever was.
    assert!(datadir.join("run/health.addr").exists());
    assert!(datadir.join(".lock").exists());
    assert_eq!(
        fs::read_to_string(datadir.join("network")).unwrap(),
        "mainnet f9beb4d9\n"
    );
    assert!(!datadir.join("rpc.sock").exists());
    assert!(!datadir.join("rpc.token").exists());

    // A script that is not one is an error, not a default.
    fs::write(datadir.join(NodeScript::FILE_NAME), b"{\"methods\":[]}").unwrap();
    let mut node = start_conf(&conf, &dir);
    assert_eq!(node.wait_exit().code(), Some(2), "{}", node.report());
    assert!(
        node.stderr().contains("fake-node.json"),
        "{}",
        node.stderr()
    );
}

#[test]
fn a_held_datadir_and_another_networks_datadir_are_refused_as_by_the_node() {
    let (dir, conf, datadir) = with_conf(&["regtest=1", "rpc=1"]);
    let mut first = start_conf(&conf, &dir);
    let socket = datadir.join("rpc.sock");
    first.wait_socket(&socket);

    // A second node on the same datadir.
    let other = TempDir::new("second").unwrap();
    let mut second = start(&binary(), &["--conf", conf.to_str().unwrap()], other.path());
    let status = second.wait_exit();
    assert_eq!(status.code(), Some(1), "{}", second.report());
    assert_eq!(
        second.stderr().lines().last().unwrap(),
        format!(
            "Error: Cannot obtain a lock on directory {}. rbitcoin is probably already running.",
            datadir.display()
        )
    );
    // The first is undisturbed.
    assert_eq!(rpc(&socket, "getblockcount").status, 200);
    assert_eq!(rpc(&socket, "stop").status, 200);
    assert_eq!(first.wait_exit().code(), Some(0));

    // The same datadir for another network.
    fs::write(
        &conf,
        format!("datadir={}\nnetwork=testnet4\nrpc=1\n", datadir.display()),
    )
    .unwrap();
    let mut wrong = start_conf(&conf, &dir);
    let status = wrong.wait_exit();
    assert_eq!(status.code(), Some(1), "{}", wrong.report());
    assert_eq!(
        wrong.stderr().lines().last().unwrap(),
        "Error: Wrong datadir for network? stored network regtest fabfb5da does not match started \
         network testnet4 1c163f28. Use a separate --datadir for each network."
    );
    assert_eq!(
        fs::read_to_string(datadir.join("network")).unwrap(),
        "regtest fabfb5da\n"
    );
}

#[test]
fn tcp_rpc_takes_the_token_and_a_custom_socket_path_is_group_writable() {
    let dir = TempDir::short().unwrap();
    let datadir = dir.join("node");
    let socket = dir.join("custom.sock");
    let token_file = dir.join("custom.token");
    let conf = dir.join("rbw-node.conf");
    fs::write(
        &conf,
        format!(
            "datadir={}\nregtest=1\nrpc_listen=127.0.0.1:0\nrpc_socket={}\nrpc_token_file={}\n",
            datadir.display(),
            socket.display(),
            token_file.display()
        ),
    )
    .unwrap();
    // A token that is already there is kept, as the node keeps its own.
    fs::write(&token_file, "abc123\n").unwrap();

    let mut node = start_conf(&conf, &dir);
    let addr = node.wait_addr(&datadir, "rpc");
    node.wait_socket(&socket);
    assert_eq!(mode(&socket), 0o660);
    assert!(!datadir.join("rpc.sock").exists());
    assert!(!datadir.join("rpc.token").exists());

    let call = |authorization: Option<&str>| {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        exchange(stream, &rpc_request("getblockchaininfo", authorization))
    };
    assert_eq!(call(None).status, 401);
    assert_eq!(call(Some("Bearer wrong")).status, 401);
    let reply = call(Some("Bearer abc123"));
    assert_eq!(reply.status, 200);
    assert!(
        String::from_utf8(reply.body)
            .unwrap()
            .contains("\"chain\":\"regtest\"")
    );
    // The socket asks for none.
    assert_eq!(rpc(&socket, "getblockchaininfo").status, 200);

    // `stop` over TCP stops it as well.
    let stream = TcpStream::connect(addr).unwrap();
    assert_eq!(
        exchange(stream, &rpc_request("stop", Some("Bearer abc123"))).status,
        200
    );
    assert_eq!(node.wait_exit().code(), Some(0), "{}", node.report());
}

/// Sends `signal` (a name as `kill` takes it) to the node.
fn send_signal(node: &Node, signal: &str) {
    let kill = Command::new("sh")
        .args(["-c", &format!("kill -{signal} {}", node.child.id())])
        .status()
        .unwrap();
    assert!(kill.success(), "kill -{signal}");
}

fn stopped_note(datadir: &Path) -> String {
    fs::read_to_string(datadir.join(STOPPED_FILE_NAME)).unwrap_or_default()
}

#[test]
fn rpc_opens_late_when_the_script_says_so_and_sigterm_is_an_orderly_stop() {
    let (dir, conf, datadir) = with_conf(&["regtest", "rpc=1", "health_listen=127.0.0.1:0"]);
    NodeScript {
        rpc_delay: Duration::from_millis(1500),
        exit_delay: Duration::from_secs(2),
        exit_code: 9,
        ..NodeScript::default()
    }
    .write_to(&datadir)
    .unwrap();
    let mut node = start_conf(&conf, &dir);
    let health = node.wait_addr(&datadir, "health");
    assert_eq!(http_get(health, "/healthz").status, 200);
    let socket = datadir.join("rpc.sock");
    node.wait_socket(&socket);
    // The health address was published at least the delay before the socket was bound.
    let published = fs::metadata(datadir.join("run/health.addr"))
        .unwrap()
        .modified()
        .unwrap();
    let bound = fs::symlink_metadata(&socket).unwrap().modified().unwrap();
    let gap = bound.duration_since(published).unwrap();
    assert!(gap >= Duration::from_secs(1), "{gap:?}");
    assert_eq!(stopped_note(&datadir), "");

    // SIGTERM is the node's orderly stop (rbitcoin:crates/rbitcoin-node/src/run.rs:170-229): the fake
    // notes it, takes the script's time with its listeners up, and exits with the script's status.
    let asked = Instant::now();
    send_signal(&node, "TERM");
    node.wait_for("the note of the stop", || {
        (stopped_note(&datadir) == "reason signal 15\n").then_some(())
    });
    assert_eq!(http_get(health, "/healthz").status, 200);
    // A second signal, of any of the five, changes nothing.
    send_signal(&node, "TERM");
    send_signal(&node, "INT");
    let status = node.wait_exit();
    assert_eq!(status.code(), Some(9), "{status:?}\n{}", node.report());
    assert!(
        asked.elapsed() >= Duration::from_secs(2),
        "{:?}",
        asked.elapsed()
    );
    assert_eq!(stopped_note(&datadir), "reason signal 15\nexit 9\n");
    assert!(
        node.stderr()
            .ends_with("fake rbitcoin-node: stopping (signal 15)\n"),
        "{}",
        node.stderr()
    );
    // The node leaves its socket file behind; nobody listens on it.
    assert!(socket.exists());
    assert!(UnixStream::connect(&socket).is_err());
}

#[test]
fn each_of_the_nodes_five_stop_signals_stops_it_and_sigkill_notes_nothing() {
    // rbitcoin:crates/rbitcoin-node/src/run.rs:170-229
    for (name, number) in [
        ("TERM", 15),
        ("INT", 2),
        ("HUP", 1),
        ("USR1", 10),
        ("USR2", 12),
    ] {
        let (dir, conf, datadir) = with_conf(&["regtest", "health_listen=127.0.0.1:0"]);
        NodeScript {
            exit_code: 4,
            ..NodeScript::default()
        }
        .write_to(&datadir)
        .unwrap();
        let mut node = start_conf(&conf, &dir);
        node.wait_addr(&datadir, "health");
        // The marker is written after the lock: the node is past its start.
        node.wait_for("the network marker", || {
            datadir.join("network").exists().then_some(())
        });
        send_signal(&node, name);
        let status = node.wait_exit();
        assert_eq!(
            status.code(),
            Some(4),
            "{name}: {status:?}\n{}",
            node.report()
        );
        assert_eq!(
            stopped_note(&datadir),
            format!("reason signal {number}\nexit 4\n"),
            "{name}"
        );
    }

    // What a run noted is gone when the next one starts, and a kill leaves no note.
    let (dir, conf, datadir) = with_conf(&["regtest", "health_listen=127.0.0.1:0"]);
    fs::create_dir_all(&datadir).unwrap();
    fs::write(
        datadir.join(STOPPED_FILE_NAME),
        "reason of an earlier run\n",
    )
    .unwrap();
    let mut node = start_conf(&conf, &dir);
    node.wait_addr(&datadir, "health");
    node.wait_for("the network marker", || {
        datadir.join("network").exists().then_some(())
    });
    assert_eq!(stopped_note(&datadir), "");
    send_signal(&node, "KILL");
    let status = node.wait_exit();
    assert_eq!(status.signal(), Some(9), "{status:?}\n{}", node.report());
    assert_eq!(stopped_note(&datadir), "");
    assert!(!node.stderr().contains("stopping"));
}
