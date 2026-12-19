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
use rbw_signerlink::{Received, Request, RequestReader, reply_frame};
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
        process.send(&config(chain, threads));
        let edge = process.link(Role::Edge);
        // What it asks of the chain is never answered: the end of the link is closed.
        drop(process.link(Role::Chain));
        (process, Client::new(edge).unwrap())
    }

    /// Our end of a link to a process it may ask, or that asks it.
    fn link(&self, peer: Role) -> UnixStream {
        let (ours, theirs) = UnixStream::pair().unwrap();
        write_worker_link(&self.launcher, peer, theirs).unwrap();
        ours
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

fn config(chain: Chain, threads: u32) -> Message {
    configured(chain, threads, /* signer */ false)
}

fn configured(chain: Chain, threads: u32, signer: bool) -> Message {
    Message::UtilConfig(UtilConfig {
        chain,
        threads,
        tx_index: false,
        signer,
    })
}

fn call(method: &str, params: &str) -> Call {
    Call {
        method: method.into(),
        user: b"__cookie__".to_vec(),
        peer: None,
        wallet: None,
        file: None,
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

/// What it does not know of the chain it asks the process at the other end of the second link.
#[test]
fn it_asks_the_chain() {
    let mut process = Process::start();
    process.greet();
    process.send(&config(Chain::Regtest, 2));
    let edge = Client::new(process.link(Role::Edge)).unwrap();
    let chain = process.link(Role::Chain);
    let asked = std::thread::spawn(move || {
        let names = std::sync::Mutex::new(Vec::new());
        let handler = |call: &Call| {
            names.lock().unwrap().push(call.method.clone());
            // Not serving, as `rbw-chain` says it.
            Ok::<_, rbw_rpc_model::RpcError>(vec![1])
        };
        rbw_worker::serve(&chain, std::num::NonZeroUsize::MIN, &handler).unwrap();
        names.into_inner().unwrap()
    });
    let params = format!("[[\"{}\"]]", "ab".repeat(32));
    assert_eq!(
        edge.call(&call("gettxoutproof", &params)),
        Ok(Reply::Error {
            code: -28,
            message: b"Waiting for the node".to_vec()
        })
    );
    process.send(&Message::Shutdown);
    assert_eq!(process.end(), (true, String::new()));
    assert_eq!(asked.join().unwrap(), [b"raw_transaction".to_vec()]);

    // Nobody is there to ask.
    let (_process, client) = Process::serving(Chain::Regtest, 1);
    assert_eq!(
        client.call(&call("gettxoutproof", &params)),
        Ok(Reply::Error {
            code: -1,
            message: b"rbw-chain has stopped".to_vec()
        })
    );
}

/// With `-signer` the launcher runs it, and is asked on a link of its own. While it runs, other calls are answered.
#[test]
fn it_asks_the_launcher_for_the_signer() {
    let mut process = Process::start();
    process.greet();
    process.send(&configured(Chain::Regtest, 2, true));
    let edge = Client::new(process.link(Role::Edge)).unwrap();
    drop(process.link(Role::Chain));
    let mut signer = process.link(Role::Launcher);
    let asked = {
        let edge = edge.clone();
        std::thread::spawn(move || edge.call(&call("enumeratesigners", "[]")))
    };
    let mut reader = RequestReader::new();
    loop {
        match reader.read(&mut signer).unwrap() {
            Received::Request(request) => break assert!(request == Request::Enumerate),
            Received::End => panic!("the process is gone"),
            Received::Part | Received::Nothing => {}
        }
    }
    let reply = edge.call(&call("validateaddress", "[\"x\"]"));
    assert!(matches!(reply, Ok(Reply::Result(_))), "{reply:?}");
    assert!(!asked.is_finished());
    let frame = reply_frame(&rbw_signerlink::Reply::Enumerated {
        command: b"mock".to_vec(),
        line: br#"[{"fingerprint":"00000001","model":"m"}]"#.to_vec(),
    });
    std::io::Write::write_all(&mut signer, &frame.unwrap()).unwrap();
    assert_eq!(
        asked.join().unwrap(),
        Ok(Reply::Result(
            br#"{"signers":[{"fingerprint":"00000001","name":"m"}]}"#.to_vec()
        ))
    );

    // The launcher's end goes away while it is asked: the call ends, and the process with it.
    let asked = {
        let edge = edge.clone();
        std::thread::spawn(move || edge.call(&call("enumeratesigners", "[]")))
    };
    while !matches!(reader.read(&mut signer), Ok(Received::Request(_))) {}
    process.send(&Message::Shutdown);
    drop(signer);
    assert_eq!(
        asked.join().unwrap(),
        Ok(Reply::Error {
            code: -1,
            message: b"The external signer cannot be reached".to_vec()
        })
    );
    assert_eq!(process.end(), (true, String::new()));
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
    configured.send(&config(Chain::Main, 1));
    configured
        .launcher
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    assert_eq!(configured.end(), (true, String::new()));
    let mut linked = Process::start();
    linked.greet();
    linked.send(&config(Chain::Main, 1));
    let _edge = linked.link(Role::Edge);
    linked.send(&Message::Shutdown);
    assert_eq!(linked.end(), (true, String::new()));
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
    process.send(&config(Chain::Regtest, 1));
    let edge = process.link(Role::Edge);
    let _chain = process.link(Role::Chain);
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
    let wrong: [fn(&Process); 7] = [
        |p| p.send(&Message::NodeServing),
        |p| p.send(&Message::WorkerLink { peer: Role::Edge }),
        |p| drop(p.link(Role::Edge)),
        |p| {
            p.send(&config(Chain::Main, 1));
            p.send(&Message::WorkerLink { peer: Role::Edge });
        },
        |p| {
            p.send(&config(Chain::Main, 1));
            drop(p.link(Role::Chain));
        },
        |p| {
            p.send(&config(Chain::Main, 1));
            drop(p.link(Role::Edge));
            drop(p.link(Role::Edge));
        },
        |p| {
            p.send(&config(Chain::Main, 1));
            drop(p.link(Role::Edge));
            p.send(&Message::WorkerLink { peer: Role::Chain });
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
