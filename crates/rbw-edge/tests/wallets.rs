//! The real `rbw-edge` with wallets: the test is the launcher and the wallet processes too (`docs/m1-plan.md`
//! section 1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::{Shutdown, SocketAddr};
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use common::{Binary, Edge, Http, Node, cookie_auth, post, rpc_config};
use rbw_ipc::{FileAccess, Message, Role, WalletDirEntry, WalletPurpose};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_testkit::Answer;
use rbw_worker::{Call, serve};

/// An edge with wallets whose warmup is over, and its address.
fn start() -> (Edge, SocketAddr) {
    let (mut edge, addr) = start_in_warmup();
    edge.send(&Message::WarmupFinished);
    edge.wait_warmup_ended();
    (edge, addr)
}

fn start_in_warmup() -> (Edge, SocketAddr) {
    let mut config = rpc_config();
    config.wallets = true;
    Edge::start_one(Binary::Product, config)
}

/// The body of the reply to a call.
fn call(addr: SocketAddr, path: &str, method: &str, params: &str) -> String {
    let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
    let reply = Http::connect(addr).request(post(path, Some(&cookie_auth()), body));
    String::from_utf8(reply.body).unwrap().trim_end().to_owned()
}

/// The same from another thread.
fn calling(
    addr: SocketAddr,
    path: &'static str,
    method: &'static str,
    params: &'static str,
) -> JoinHandle<String> {
    thread::spawn(move || call(addr, path, method, params))
}

fn result(json: &str) -> String {
    format!(r#"{{"result":{json},"error":null,"id":1}}"#)
}

fn error(code: i32, message: &str) -> String {
    let message = message.replace('"', "\\\"");
    format!(r#"{{"result":null,"error":{{"code":{code},"message":"{message}"}},"id":1}}"#)
}

/// The edge's next word that is not about the node.
fn recv(edge: &mut Edge) -> Message {
    loop {
        match edge.recv() {
            Ok(Message::NodeServing) | Ok(Message::WarmupEnded) => {}
            Ok(message) => return message,
            Err(error) => panic!("{error:?}\n{}", edge.log_text()),
        }
    }
}

/// The edge asks for a process: its number.
fn asked_for(edge: &mut Edge, name: &[u8], of: WalletPurpose) -> u64 {
    asked_with(edge, name, of).0
}

/// The same, and the backup the launcher is to open for a restore.
fn asked_with(edge: &mut Edge, name: &[u8], of: WalletPurpose) -> (u64, Option<Vec<u8>>) {
    match recv(edge) {
        Message::WalletStart {
            id,
            wallet,
            purpose,
            file,
        } => {
            assert_eq!((wallet.as_slice(), purpose), (name, of));
            assert_ne!(id, 0);
            if of != WalletPurpose::Restore {
                assert_eq!(file, None);
            }
            (id, file)
        }
        other => panic!("{other:?}"),
    }
}

/// A wallet process.
struct Wallet {
    calls: Arc<Mutex<Vec<Call>>>,
    link: UnixStream,
}

impl Wallet {
    /// Tells the edge that the process runs; `handler` is the process.
    fn run<F>(edge: &Edge, id: u64, name: &[u8], handler: F) -> Self
    where
        F: Fn(&Call) -> Result<Vec<u8>, RpcError> + Send + Sync + 'static,
    {
        let (edge_end, wallet_end) = UnixStream::pair().unwrap();
        edge.send(&Message::WalletStarted {
            id,
            wallet: name.to_vec(),
        });
        edge.send_link(Role::Wallet, edge_end);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let link = wallet_end.try_clone().unwrap();
        {
            let calls = Arc::clone(&calls);
            thread::spawn(move || {
                let handler = move |call: &Call| {
                    calls.lock().unwrap().push(call.clone());
                    handler(call)
                };
                let _ = serve(&wallet_end, NonZeroUsize::new(4).unwrap(), &handler);
                let _ = wallet_end.shutdown(Shutdown::Both);
            });
        }
        Self { calls, link }
    }

    /// One that answers every call with its method's name.
    fn echo(edge: &Edge, id: u64, name: &[u8]) -> Self {
        Self::run(edge, id, name, |call| {
            Ok([b"\"".as_slice(), &call.method, b"\""].concat())
        })
    }

    /// Creates `name` from a client to the table.
    fn create(edge: &mut Edge, addr: SocketAddr, name: &'static str) -> Self {
        let params: &'static str = Box::leak(format!("[\"{name}\"]").into_boxed_str());
        let client = calling(addr, "/", "createwallet", params);
        let id = asked_for(edge, name.as_bytes(), WalletPurpose::Create);
        let wallet = Self::echo(edge, id, name.as_bytes());
        assert_eq!(client.join().unwrap(), result("\"createwallet\""));
        wallet
    }

    fn methods(&self) -> Vec<String> {
        let calls = self.calls.lock().unwrap();
        calls
            .iter()
            .map(|call| String::from_utf8(call.method.clone()).unwrap())
            .collect()
    }
}

const NO_WALLET: &str = "No wallet is loaded. Load a wallet using loadwallet or create a new one with createwallet. (Note: A default wallet is no longer automatically created)";
const MULTIPLE: &str = "Multiple wallets are loaded. Please select which wallet to use by requesting the RPC through the /wallet/<walletname> URI path.";
const NOT_LOADED: &str = "Requested wallet does not exist or is not loaded";

/// `-28` until the launcher says that the wallets of the startup are open (TR-070), and then those wallets.
#[test]
fn warmup_lasts_until_the_wallets_are_open() {
    let (mut edge, addr) = start_in_warmup();
    assert!(call(addr, "/", "listwallets", "[]").contains("\"code\":-28"));
    assert!(call(addr, "/", "getblockcount", "[]").contains("\"code\":-28"));
    let _first = Wallet::echo(&edge, 0, b"first");
    let second = Wallet::echo(&edge, 0, b"");
    assert!(call(addr, "/", "listwallets", "[]").contains("\"code\":-28"));
    edge.send(&Message::WarmupFinished);
    edge.wait_warmup_ended();
    // No call answers -28 any more once the edge has answered warmup_ended (LA-211).
    assert_eq!(
        call(addr, "/", "listwallets", "[]"),
        result(r#"["first",""]"#)
    );
    assert_eq!(
        call(addr, "/wallet/", "unloadwallet", "[]"),
        result("\"unloadwallet\"")
    );
    assert_eq!(second.methods(), ["unloadwallet"]);
    edge.shutdown();
}

/// TR-051: which wallet a call is for; the rules for arguments come first.
#[test]
fn a_wallet_is_found_by_path_or_because_it_is_the_only_one() {
    let (mut edge, addr) = start();
    let unload = |path: &str, params: &str| call(addr, path, "unloadwallet", params);
    assert_eq!(unload("/wallet/w", "[]"), error(-18, NOT_LOADED));
    assert_eq!(unload("/", "[\"w\"]"), error(-18, NOT_LOADED));
    assert!(unload("/wallet/w", "[1,2,3]").contains("\"code\":-1,"));

    let info = |path: &str, params: &str| call(addr, path, "getwalletinfo", params);
    assert_eq!(info("/", "[]"), error(-18, NO_WALLET));
    assert_eq!(info("/wallet/", "[]"), error(-18, NOT_LOADED));
    assert!(info("/", "[1]").contains("\"code\":-1,"));

    let w1 = Wallet::create(&mut edge, addr, "w1");
    assert_eq!(info("/", "[]"), result("\"getwalletinfo\""));
    assert_eq!(info("/wallet/w", "[]"), error(-18, NOT_LOADED));
    let w2 = Wallet::create(&mut edge, addr, "a/b");
    assert_eq!(info("/", "[]"), error(-19, MULTIPLE));
    assert!(info("/", "[1]").contains("\"code\":-1,"));
    // What the process has to say of the arguments is the process's.
    assert_eq!(info("/wallet/w1", "[1]"), result("\"getwalletinfo\""));
    assert_eq!(
        call(addr, "/", "listwallets", "[]"),
        result(r#"["w1","a/b"]"#)
    );
    // `EnsureUniqueWalletName`, TR-052.
    assert_eq!(
        unload("/wallet/w1", "[\"a/b\"]"),
        error(
            -8,
            "The RPC endpoint wallet and the wallet name parameter specify different wallets"
        )
    );
    assert_eq!(
        unload("/", "[]"),
        error(
            -8,
            "Either the RPC endpoint wallet or the wallet name parameter must be provided"
        )
    );
    assert_eq!(unload("/wallet/a%2Fb", "[]"), result("\"unloadwallet\""));
    assert_eq!(call(addr, "/", "listwallets", "[]"), result(r#"["w1"]"#));
    assert_eq!(unload("/", "[\"w1\"]"), result("\"unloadwallet\""));
    assert_eq!(call(addr, "/", "listwallets", "[]"), result("[]"));
    assert_eq!(
        w1.methods(),
        [
            "createwallet",
            "getwalletinfo",
            "getwalletinfo",
            "unloadwallet"
        ]
    );
    assert_eq!(w2.methods(), ["createwallet", "unloadwallet"]);
    assert_eq!(
        w2.calls.lock().unwrap()[1].wallet.as_deref(),
        Some(b"a/b".as_slice())
    );
    edge.shutdown();
}

/// LA-203: the parameters go to the process as they were written, and the launcher is told the name alone.
#[test]
fn a_wallet_is_created_by_its_process() {
    let (mut edge, addr) = start();
    let client = calling(
        addr,
        "/wallet/elsewhere",
        "createwallet",
        r#"{"wallet_name":"w1", "passphrase" : "secret","load_on_startup":true}"#,
    );
    let id = asked_for(&mut edge, b"w1", WalletPurpose::Create);
    let wallet = Wallet::run(&edge, id, b"w1", |_| Ok(br#"{"name":"w1"}"#.to_vec()));
    assert_eq!(client.join().unwrap(), result(r#"{"name":"w1"}"#));
    assert_eq!(
        wallet.calls.lock().unwrap()[0].params,
        br#"{"wallet_name":"w1", "passphrase" : "secret","load_on_startup":true}"#
    );
    // It is loaded, so it cannot be loaded, and nobody is asked.
    assert_eq!(
        call(addr, "/", "loadwallet", "[\"w1\"]"),
        error(-35, "Wallet \"w1\" is already loaded.")
    );
    edge.shutdown();
}

/// `restorewallet` is as `createwallet`: the launcher is told the name, and where the backup is, which it opens for the
/// process (LA-203, LA-205). The call names the request.
#[test]
fn a_wallet_is_restored_by_its_process() {
    let (mut edge, addr) = start();
    let params = r#"{"backup_file":"/elsewhere/b.bak","wallet_name":"w1"}"#;
    let client = calling(addr, "/", "restorewallet", params);
    let (id, file) = asked_with(&mut edge, b"w1", WalletPurpose::Restore);
    assert_eq!(file.as_deref(), Some(b"/elsewhere/b.bak".as_slice()));
    let wallet = Wallet::run(&edge, id, b"w1", |_| Ok(br#"{"name":"w1"}"#.to_vec()));
    assert_eq!(client.join().unwrap(), result(r#"{"name":"w1"}"#));
    let restored = wallet.calls.lock().unwrap()[0].clone();
    assert_eq!(
        (restored.params.as_slice(), restored.file),
        (params.as_bytes(), Some(id))
    );
    assert_eq!(call(addr, "/", "listwallets", "[]"), result(r#"["w1"]"#));

    // It is the process that says that there is one.
    let client = calling(addr, "/", "restorewallet", r#"["w1","/b.bak"]"#);
    let id = asked_for(&mut edge, b"w1", WalletPurpose::Restore);
    let _other = Wallet::run(&edge, id, b"w1", |_| {
        Err(RpcError::new(RpcErrorCode::WalletAlreadyExists, "there"))
    });
    assert_eq!(client.join().unwrap(), error(-36, "there"));
    assert_eq!(call(addr, "/", "listwallets", "[]"), result(r#"["w1"]"#));
    assert_eq!(
        call(addr, "/wallet/w1", "unloadwallet", "[]"),
        result(r#"{"name":"w1"}"#)
    );
    // The rules for arguments come first.
    assert!(call(addr, "/", "restorewallet", r#"["w1"]"#).contains("\"code\":-1,"));
    assert!(call(addr, "/", "restorewallet", r#"["w1",1]"#).contains("\"code\":-3,"));
    edge.shutdown();
}

/// The launcher's `file_open` for a call: its number.
fn file_open(edge: &mut Edge, name: &[u8], path: &[u8], access: FileAccess) -> u64 {
    match recv(edge) {
        Message::FileOpen {
            id,
            wallet,
            path: asked,
            access: how,
        } => {
            assert_eq!(
                (wallet.as_slice(), asked.as_slice(), how),
                (name, path, access)
            );
            id
        }
        other => panic!("{other:?}"),
    }
}

/// LA-205: the launcher opens the path of `backupwallet` and `exportwatchonlywallet` for the wallet's process, and only
/// when it has the call goes to the process, with the number of the request. What became of an export is said after it.
#[test]
fn the_launcher_opens_a_path_before_the_call_goes() {
    let (mut edge, addr) = start();
    let client = calling(addr, "/", "createwallet", r#"["w1"]"#);
    let id = asked_for(&mut edge, b"w1", WalletPurpose::Create);
    let wallet = Wallet::run(&edge, id, b"w1", |call| {
        if call.params.windows(4).any(|part| part == b"fail") {
            return Err(RpcError::new(RpcErrorCode::WalletError, "failed"));
        }
        Ok([b"\"".as_slice(), &call.method, b"\""].concat())
    });
    assert_eq!(client.join().unwrap(), result("\"createwallet\""));
    let last = || wallet.calls.lock().unwrap().last().cloned().unwrap();

    let client = calling(addr, "/wallet/w1", "backupwallet", r#"["/b/w.bak"]"#);
    let id = file_open(&mut edge, b"w1", b"/b/w.bak", FileAccess::Write);
    thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(wallet.methods(), ["createwallet"]);
    edge.send(&Message::FileReady { id });
    assert_eq!(client.join().unwrap(), result("\"backupwallet\""));
    assert_eq!(last().file, Some(id));

    // To the empty name and `:memory:` Core makes no file, and what is no text is the process's to refuse: nothing is
    // opened. Nor for a wallet that is not loaded.
    for params in [r#"[""]"#, r#"[":memory:"]"#, "[1]"] {
        assert_eq!(
            call(addr, "/wallet/w1", "backupwallet", params),
            result("\"backupwallet\"")
        );
        assert_eq!(last().file, None);
    }
    assert_eq!(
        call(addr, "/wallet/w2", "backupwallet", r#"["/b/w.bak"]"#),
        error(-18, NOT_LOADED)
    );

    // What became of an export is said after it, and the client has its answer once the launcher has done with it.
    let closed = |edge: &mut Edge, id: u64, failed: bool, client: thread::JoinHandle<String>| {
        match recv(edge) {
            Message::FileClose { id: closed, remove } => assert_eq!((closed, remove), (id, failed)),
            other => panic!("{other:?}"),
        }
        thread::sleep(std::time::Duration::from_millis(200));
        assert!(!client.is_finished());
        edge.send(&Message::FileReady { id });
        client.join().unwrap()
    };
    let client = calling(addr, "/", "exportwatchonlywallet", r#"["/b/e.dat"]"#);
    let id = file_open(&mut edge, b"w1", b"/b/e.dat", FileAccess::Create);
    edge.send(&Message::FileReady { id });
    assert_eq!(
        closed(&mut edge, id, false, client),
        result("\"exportwatchonlywallet\"")
    );
    assert_eq!(last().file, Some(id));
    // A failed export leaves no file (`core:src/wallet/export.cpp:60-62`): the launcher removes the one it made.
    let client = calling(addr, "/", "exportwatchonlywallet", r#"["/b/fail"]"#);
    let id = file_open(&mut edge, b"w1", b"/b/fail", FileAccess::Create);
    edge.send(&Message::FileReady { id });
    assert_eq!(closed(&mut edge, id, true, client), error(-4, "failed"));
    edge.shutdown();
}

/// An error leaves no wallet, and its process is let go.
#[test]
fn a_wallet_that_cannot_be_opened_is_not_in_the_table() {
    let (mut edge, addr) = start();
    let client = calling(addr, "/", "loadwallet", "[\"w\"]");
    let id = asked_for(&mut edge, b"w", WalletPurpose::Load);
    let wallet = Wallet::run(&edge, id, b"w", |_| {
        Err(RpcError::new(RpcErrorCode::WalletError, "no"))
    });
    assert_eq!(client.join().unwrap(), error(-4, "no"));
    // The end of its link is the process's end.
    let mut byte = [0];
    assert_eq!(
        std::io::Read::read(&mut &wallet.link, &mut byte).unwrap(),
        0
    );
    assert_eq!(call(addr, "/", "listwallets", "[]"), result("[]"));

    // The launcher has none.
    let client = calling(addr, "/", "loadwallet", "[\"w\"]");
    let id = asked_for(&mut edge, b"w", WalletPurpose::Load);
    edge.send(&Message::WalletStartFailed {
        id,
        text: "Unable to start rbw-walletd".into(),
    });
    assert_eq!(
        client.join().unwrap(),
        error(-4, "Unable to start rbw-walletd")
    );

    // The process ends before it answers.
    let client = calling(addr, "/", "loadwallet", "[\"w\"]");
    let id = asked_for(&mut edge, b"w", WalletPurpose::Load);
    let (edge_end, gone) = UnixStream::pair().unwrap();
    drop(gone);
    edge.send(&Message::WalletStarted {
        id,
        wallet: b"w".to_vec(),
    });
    edge.send_link(Role::Wallet, edge_end);
    assert_eq!(
        client.join().unwrap(),
        error(-1, "The wallet process has stopped")
    );
    // The rules for arguments come before any of it.
    assert!(call(addr, "/", "createwallet", "[]").contains("\"code\":-1,"));
    assert!(call(addr, "/", "loadwallet", "[1]").contains("\"code\":-3,"));
    edge.shutdown();
}

/// LA-206: a process that ends is a wallet that is not loaded; the others go on.
#[test]
fn a_wallet_whose_process_ends_is_not_loaded() {
    let (mut edge, addr) = start();
    let w1 = Wallet::create(&mut edge, addr, "w1");
    let _w2 = Wallet::create(&mut edge, addr, "w2");
    w1.link.shutdown(Shutdown::Both).unwrap();
    assert_eq!(
        call(addr, "/wallet/w1", "unloadwallet", "[]"),
        error(-18, NOT_LOADED)
    );
    assert_eq!(call(addr, "/", "listwallets", "[]"), result(r#"["w2"]"#));
    edge.send(&Message::WalletGone {
        wallet: b"w2".to_vec(),
    });
    while call(addr, "/", "listwallets", "[]") != result("[]") {}
    // One that is not there.
    edge.send(&Message::WalletGone {
        wallet: b"w2".to_vec(),
    });
    edge.shutdown();
}

/// `listwalletdir` (`core:src/wallet/rpc/wallet.cpp:163-179`).
#[test]
fn the_wallet_directory_is_the_launchers() {
    let (mut edge, addr) = start();
    let client = calling(addr, "/", "listwalletdir", "[]");
    let id = match recv(&mut edge) {
        Message::WalletDirQuery { id } => id,
        other => panic!("{other:?}"),
    };
    let entry = |name: &str, legacy| WalletDirEntry {
        name: name.into(),
        legacy,
    };
    edge.send(&Message::WalletDirAnswer {
        id,
        wallets: vec![entry("", false), entry("old", true)],
    });
    assert_eq!(
        client.join().unwrap(),
        result(
            r#"{"wallets":[{"name":"","warnings":[]},{"name":"old","warnings":["This wallet is a legacy wallet and will need to be migrated with migratewallet before it can be loaded"]}]}"#
        )
    );
    assert!(call(addr, "/", "listwalletdir", "[1]").contains("\"code\":-1,"));
    edge.shutdown();
}

/// The node's answer to a package of two transactions.
fn package() -> String {
    let of = |id: &str| {
        let (txid, wtxid) = (id.repeat(32), "0f".repeat(32));
        format!(r#""{wtxid}":{{"txid":"{txid}","vsize":100}}"#)
    };
    // The same key twice is no matter here.
    let (one, two) = (of("b2"), of("c3"));
    format!(
        r#"{{"package_msg":"success","tx-results":{{{one},{two}}},"replaced-transactions":[]}}"#
    )
}

/// CS-061, CS-062 and CS-090: every wallet has seen what a call did to the node, or to the clock, before the client has its
/// answer, and a call that the node refused did nothing.
#[test]
fn every_wallet_sees_what_a_call_does_to_the_node() {
    let node = Node::regtest();
    let order = Arc::new(Mutex::new(Vec::new()));
    {
        let order = Arc::clone(&order);
        node.fake.on_unknown(move |call| {
            order.lock().unwrap().push(format!("node {}", call.method));
            match call.method {
                "submitblock" => Answer::error(-22, "Block decode failed"),
                "setmocktime" | "mockscheduler" => Answer::result("null"),
                "sendrawtransaction" => Answer::result(format!("\"{}\"", "a1".repeat(32))),
                "submitpackage" => Answer::result(package()),
                _ => Answer::result("\"done\""),
            }
        });
    }
    let mut config = node.config();
    config.wallets = true;
    let (mut edge, addr) = Edge::start_one(Binary::Product, config);
    edge.send(&Message::WarmupFinished);
    // The calls below reach the node, which the edge calls only once its probe has found it (TR-104); the end of the
    // warmup does not wait for that (gate of 2026-12-06: `-28 Waiting for the node`).
    edge.wait_warmup_ended();
    edge.wait_node_serving();
    let wallet = |edge: &Edge, id: u64, name: &'static str| {
        let order = Arc::clone(&order);
        Wallet::run(edge, id, name.as_bytes(), move |call| {
            let method = String::from_utf8(call.method.clone()).unwrap();
            let params = String::from_utf8(call.params.clone()).unwrap();
            order
                .lock()
                .unwrap()
                .push(format!("{name} {method} {params}"));
            if name == "two"
                && ["syncwithvalidationinterfacequeue", "rbw_sent"].contains(&method.as_str())
            {
                return Err(RpcError::new(RpcErrorCode::InWarmup, "not now"));
            }
            Ok(b"null".to_vec())
        })
    };
    let _one = wallet(&edge, 0, "one");
    while !call(addr, "/", "listwallets", "[]").contains("one") {}
    let seen = || std::mem::take(&mut *order.lock().unwrap());
    seen();

    // A call that changes the chain, with one wallet, and one that does not.
    let txid = |byte: &str| format!("\"{}\"", byte.repeat(32));
    for (method, params, answer, told) in [
        (
            "generatetoaddress",
            r#"[1,"a"]"#,
            "\"done\"".to_owned(),
            "[]".to_owned(),
        ),
        (
            "invalidateblock",
            r#"["00"]"#,
            "\"done\"".to_owned(),
            "[]".to_owned(),
        ),
        // The ids of what was sent: the wallet need not look for it in the whole mempool.
        (
            "sendrawtransaction",
            r#"["00"]"#,
            txid("a1"),
            format!("[{}]", txid("a1")),
        ),
        (
            "submitpackage",
            r#"[["00","00"]]"#,
            package(),
            format!("[{},{}]", txid("b2"), txid("c3")),
        ),
    ] {
        assert_eq!(call(addr, "/", method, params), result(&answer));
        assert_eq!(
            seen(),
            [format!("node {method}"), format!("one rbw_sent {told}")]
        );
    }
    // No client can say it.
    assert!(call(addr, "/", "rbw_sent", "[]").contains("Method not found"));
    assert_eq!(seen(), [""; 0]);
    assert_eq!(call(addr, "/", "getnetworkinfo", "[]"), result("\"done\""));
    assert!(call(addr, "/", "submitblock", r#"["00"]"#).contains("-22"));
    assert_eq!(seen(), ["node getnetworkinfo", "node submitblock"]);

    // The clock goes to a wallet that is opened later before its first call.
    assert_eq!(
        call(addr, "/", "setmocktime", "[1500000000]"),
        result("null")
    );
    assert_eq!(seen(), ["node setmocktime", "one setmocktime [1500000000]"]);
    let client = calling(addr, "/", "createwallet", "[\"two\"]");
    let id = asked_for(&mut edge, b"two", WalletPurpose::Create);
    let _two = wallet(&edge, id, "two");
    assert_eq!(client.join().unwrap(), result("null"));
    assert_eq!(
        seen(),
        ["two setmocktime [1500000000]", "two createwallet [\"two\"]"]
    );
    assert_eq!(
        call(addr, "/", "mockscheduler", r#"{"delta_time":60}"#),
        result("null")
    );
    // The wallets are told at the same time, so either can be the first.
    let mut told = seen();
    told[1..].sort();
    assert_eq!(
        told,
        [
            "node mockscheduler",
            "one mockscheduler [60]",
            "two mockscheduler [60]"
        ]
    );

    // A wallet that cannot: the node's answer stays what it is, and the call that asks for nothing else fails.
    assert_eq!(
        call(addr, "/", "generatetoaddress", r#"[1,"a"]"#),
        result("\"done\"")
    );
    assert_eq!(
        call(addr, "/", "syncwithvalidationinterfacequeue", "[]"),
        error(-28, "not now")
    );
    assert_eq!(seen().len(), 3 + 2);
    edge.shutdown();
}

/// The stop ends what waits for the launcher, and what a process takes long for is interrupted and answered.
#[test]
fn the_stop_ends_what_waits() {
    let (mut edge, addr) = start();
    let waiting = calling(addr, "/", "createwallet", "[\"w\"]");
    asked_for(&mut edge, b"w", WalletPurpose::Create);
    edge.send(&Message::Shutdown);
    assert_eq!(waiting.join().unwrap(), error(-9, "Shutting down"));
    assert_eq!(edge.wait_exit().code(), Some(0));

    let (mut edge, addr) = start();
    let opening = calling(addr, "/", "loadwallet", "[\"w\"]");
    let id = asked_for(&mut edge, b"w", WalletPurpose::Load);
    let (edge_end, wallet_end) = UnixStream::pair().unwrap();
    edge.send(&Message::WalletStarted {
        id,
        wallet: b"w".to_vec(),
    });
    edge.send_link(Role::Wallet, edge_end);
    let (called, is_called) = channel();
    let (interrupted, is_interrupted) = channel::<()>();
    struct Long {
        called: Mutex<std::sync::mpsc::Sender<()>>,
        interrupted: Mutex<std::sync::mpsc::Sender<()>>,
        is_interrupted: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl rbw_worker::Handler for Long {
        fn call(&self, _: &Call) -> Result<Vec<u8>, RpcError> {
            self.called.lock().unwrap().send(()).unwrap();
            self.is_interrupted.lock().unwrap().recv().unwrap();
            Err(RpcError::new(RpcErrorCode::WalletError, "interrupted"))
        }
        fn interrupt(&self) {
            let _ = self.interrupted.lock().unwrap().send(());
        }
    }
    thread::spawn(move || {
        let handler = Long {
            called: Mutex::new(called),
            interrupted: Mutex::new(interrupted),
            is_interrupted: Mutex::new(is_interrupted),
        };
        serve(&wallet_end, NonZeroUsize::MIN, &handler)
    });
    is_called.recv().unwrap();
    edge.send(&Message::Shutdown);
    assert_eq!(opening.join().unwrap(), error(-4, "interrupted"));
    assert_eq!(edge.wait_exit().code(), Some(0));
}

/// With `-disablewallet` there are no wallet methods (`core:src/rpc/server.cpp:869-876`), and nothing is said of wallets.
#[test]
fn without_wallets_there_are_no_methods() {
    let (mut edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    for method in ["listwallets", "createwallet", "getwalletinfo"] {
        assert_eq!(
            call(addr, "/wallet/w", method, "[]"),
            error(-32601, "Method not found")
        );
    }
    edge.send(&Message::WarmupFinished);
    assert_eq!(edge.wait_exit().code(), Some(1));
    assert!(edge.count_log("unexpected warmup_finished") == 1);
}
