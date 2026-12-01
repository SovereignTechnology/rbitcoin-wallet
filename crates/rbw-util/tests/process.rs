//! The binary with a launcher and an edge played by the test: its start, its calls, its end, and what it does when
//! either of them is not what it should be.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rbw_ipc::{
    BUILD_IDENTITY, CHILD_FRAME_LIMIT, Chain, Hello, Message, MessageReader, PROTOCOL_VERSION,
    RecvError, Role, UtilConfig, write_message, write_worker_link,
};
use rbw_worker::{Call, CallError, Client, Reply};

/// Long enough that a loaded machine does not trip it, short enough that a hang fails the test.
const PATIENCE: Duration = Duration::from_secs(30);

struct Process {
    child: Child,
    launcher: UnixStream,
    reader: MessageReader,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Process {
    fn start() -> Self {
        let (launcher, child_end) = UnixStream::pair().unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_rbw-util"))
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(child_end)))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let reader = MessageReader::new(launcher.try_clone().unwrap(), CHILD_FRAME_LIMIT);
        Self {
            child,
            launcher,
            reader,
        }
    }

    fn send(&self, message: &Message) {
        write_message(&self.launcher, message).unwrap();
    }

    /// Hello, hello.
    fn greet(&mut self) {
        self.send(&Message::Hello(Hello::new(Role::Launcher, BUILD_IDENTITY)));
        match self.reader.read_message(Some(PATIENCE)).unwrap() {
            Message::Hello(hello) => hello.check(Role::Util, BUILD_IDENTITY).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    /// A process that serves: the edge's end of the link.
    fn serving(chain: Chain, threads: u32) -> (Self, Client) {
        let mut process = Self::start();
        process.greet();
        process.send(&Message::UtilConfig(UtilConfig { chain, threads }));
        let (edge, util) = UnixStream::pair().unwrap();
        write_worker_link(&process.launcher, Role::Edge, util).unwrap();
        (process, Client::new(edge).unwrap())
    }

    /// Waits for the end: whether the status was success, and the log.
    fn end(&mut self) -> (bool, String) {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < PATIENCE, "the process did not end");
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut log = String::new();
        let mut stderr = self.child.stderr.take().unwrap();
        stderr.read_to_string(&mut log).unwrap();
        assert!(status.code().is_some(), "killed by a signal: {status}");
        (status.success(), log)
    }
}

fn call(method: &str, params: &str) -> Call {
    Call {
        method: method.into(),
        user: b"__cookie__".to_vec(),
        peer: None,
        wallet: None,
        params: params.into(),
    }
}

#[test]
fn it_serves_until_it_is_told_to_stop() {
    let (mut process, client) = Process::serving(Chain::Regtest, 2);
    let address = "bcrt1qtmp74ayg7p24uslctssvjm06q5phz4yrxucgnv";
    let reply = client.call(&call("validateaddress", &format!("[\"{address}\"]")));
    let Ok(Reply::Result(json)) = reply else {
        panic!("{reply:?}");
    };
    assert!(json.starts_with(b"{\"isvalid\":true,"));
    assert_eq!(
        client.call(&call("getbalance", "[]")),
        Ok(Reply::Error {
            code: -32601,
            message: b"Method not found".to_vec()
        })
    );
    process.send(&Message::Shutdown);
    assert_eq!(process.end(), (true, String::new()));
    assert_eq!(client.call(&call("m", "[]")), Err(CallError::Gone));
}

/// The chain is the launcher's word: a key of another chain is none.
#[test]
fn the_chain_is_the_configurations() {
    const KEY: &str = "cUeKHd5orzT3mz8P9pxyREHfsWtVfgsfDjiZZBcjUBAaGk1BTj7N";
    for (chain, signs) in [
        (Chain::Regtest, true),
        (Chain::Signet, true),
        (Chain::Test, true),
        (Chain::Testnet4, true),
        (Chain::Main, false),
    ] {
        let (_process, client) = Process::serving(chain, 1);
        let params = format!("[\"{KEY}\",\"m\"]");
        let reply = client
            .call(&call("signmessagewithprivkey", &params))
            .unwrap();
        assert_eq!(matches!(reply, Reply::Result(_)), signs, "{chain:?}");
    }
}

/// Many callers at once, with more of them than threads, and with a number of threads no launcher sends.
#[test]
fn calls_run_at_once() {
    for threads in [0, 1, 4] {
        let (_process, client) = Process::serving(Chain::Regtest, threads);
        let callers: Vec<_> = (0..8)
            .map(|n| {
                let client = client.clone();
                std::thread::spawn(move || {
                    for i in 0..20 {
                        let params = format!("[\"nonsense {n} {i}\"]");
                        let reply = client.call(&call("validateaddress", &params));
                        assert!(matches!(reply, Ok(Reply::Result(_))), "{reply:?}");
                    }
                })
            })
            .collect();
        for caller in callers {
            caller.join().unwrap();
        }
    }
}

/// The launcher goes away: the same as `shutdown`.
#[test]
fn the_end_of_the_channel_is_the_end() {
    let (mut process, _client) = Process::serving(Chain::Regtest, 2);
    process.launcher.shutdown(std::net::Shutdown::Both).unwrap();
    assert_eq!(process.end(), (true, String::new()));
    // At every step of the start.
    let mut early = Process::start();
    early.launcher.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(!early.end().0);
    let mut greeted = Process::start();
    greeted.greet();
    greeted.send(&Message::Shutdown);
    assert_eq!(greeted.end(), (true, String::new()));
    let mut configured = Process::start();
    configured.greet();
    configured.send(&Message::UtilConfig(UtilConfig {
        chain: Chain::Main,
        threads: 1,
    }));
    configured
        .launcher
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    assert_eq!(configured.end(), (true, String::new()));
}

/// The edge goes away: the process waits for the launcher.
#[test]
fn the_end_of_the_link_is_not_the_end() {
    let (mut process, client) = Process::serving(Chain::Regtest, 2);
    client.close();
    assert!(matches!(
        process
            .reader
            .read_message(Some(Duration::from_millis(200))),
        Err(RecvError::TimedOut)
    ));
    assert!(process.child.try_wait().unwrap().is_none());
    process.send(&Message::Shutdown);
    assert_eq!(process.end(), (true, String::new()));
}

/// An edge that sends something that is no call is not served any more, and the launcher is told by the exit.
#[test]
fn a_broken_edge_ends_the_process() {
    let mut process = Process::start();
    process.greet();
    process.send(&Message::UtilConfig(UtilConfig {
        chain: Chain::Regtest,
        threads: 1,
    }));
    let (edge, util) = UnixStream::pair().unwrap();
    write_worker_link(&process.launcher, Role::Edge, util).unwrap();
    std::io::Write::write_all(&mut &edge, b"\xff\xff\xff\xff").unwrap();
    assert_eq!(
        process.end(),
        (
            false,
            "all error rbw-util: link to the edge: a frame is longer than the limit\n".to_owned()
        )
    );
}

#[test]
fn a_launcher_of_another_build_is_not_obeyed() {
    let mut wrong_build = Hello::new(Role::Launcher, BUILD_IDENTITY);
    wrong_build.build.push('x');
    let mut wrong_protocol = Hello::new(Role::Launcher, BUILD_IDENTITY);
    wrong_protocol.protocol = PROTOCOL_VERSION + 1;
    let wrong_role = Hello::new(Role::Edge, BUILD_IDENTITY);
    for hello in [wrong_build, wrong_protocol, wrong_role] {
        let mut process = Process::start();
        process.send(&Message::Hello(hello));
        let (success, log) = process.end();
        assert!(!success);
        assert!(
            log.starts_with("all error rbw-util: control channel: "),
            "{log}"
        );
        // It said nothing.
        assert!(matches!(
            process.reader.read_message(Some(PATIENCE)),
            Err(RecvError::Closed)
        ));
    }
}

/// Messages that are not next in the start, and a link without its socket.
#[test]
fn a_wrong_message_ends_the_process() {
    let wrong: [fn(&Process); 5] = [
        |p| p.send(&Message::NodeServing),
        |p| p.send(&Message::WorkerLink { peer: Role::Edge }),
        |p| {
            let (_kept, link) = UnixStream::pair().unwrap();
            write_worker_link(&p.launcher, Role::Edge, link).unwrap();
        },
        |p| {
            p.send(&Message::UtilConfig(UtilConfig {
                chain: Chain::Main,
                threads: 1,
            }));
            p.send(&Message::WorkerLink { peer: Role::Edge });
        },
        |p| {
            p.send(&Message::UtilConfig(UtilConfig {
                chain: Chain::Main,
                threads: 1,
            }));
            let (_kept, link) = UnixStream::pair().unwrap();
            write_worker_link(&p.launcher, Role::Chain, link).unwrap();
        },
    ];
    for send in wrong {
        let mut process = Process::start();
        process.greet();
        send(&process);
        let (success, log) = process.end();
        assert!(!success);
        assert!(log.starts_with("all error rbw-util: "), "{log}");
    }
    // After the start there is one message.
    let (mut process, _client) = Process::serving(Chain::Main, 1);
    process.send(&Message::NodeServing);
    let (success, log) = process.end();
    assert!(!success);
    assert_eq!(
        log,
        "all error rbw-util: control channel: unexpected node_serving\n"
    );
}
