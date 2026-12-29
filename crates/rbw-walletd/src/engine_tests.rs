//! A wallet process without its process: calls in, answers out, a played node behind it.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use rbw_ipc::{Chain, WalletOption, WalletPlace, WalletPurpose};
use rbw_keys::destination::script_for_destination;
use rbw_keys::key_io::decode_destination;
use rbw_keys::{Transaction, TxOut};
use rbw_testkit::TempDir;
use rbw_walletproc::Engine as _;

use super::*;
use crate::host::Notify;
use crate::played::{PlayedNode, elsewhere, spend};

/// What was said to the launcher.
#[derive(Default)]
struct Said {
    lines: Mutex<Vec<String>>,
    fails: AtomicBool,
}

impl Said {
    fn say(&self, line: String) -> bool {
        lock(&self.lines).push(line);
        !self.fails.load(Ordering::SeqCst)
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut lock(&self.lines))
    }
}

impl process::Launcher for Said {
    fn opened(&self, load_on_startup: Option<bool>) -> bool {
        self.say(format!("opened {load_on_startup:?}"))
    }

    fn closed(&self, load_on_startup: Option<bool>) -> bool {
        self.say(format!("closed {load_on_startup:?}"))
    }

    fn warning(&self, text: &str) {
        self.say(format!("warning {text}"));
    }
}

impl Notify for Said {
    fn transaction(&self, _txid: &str, block: Option<(&str, u32)>) {
        let height = block.map(|(_, height)| height);
        self.say(format!("transaction {height:?}"));
    }
}

struct Wallet {
    engine: Engine<PlayedNode>,
    said: Arc<Said>,
}

/// The process of a wallet `w` in a folder.
fn process(dir: &Path, node: &Arc<PlayedNode>, options: &[(&str, &str)]) -> Wallet {
    let config = WalletConfig {
        chain: Chain::Regtest,
        magic: [0xfa, 0xbf, 0xb5, 0xda],
        client_name: "played".into(),
        wallet: b"w".to_vec(),
        purpose: WalletPurpose::Load,
        place: WalletPlace::Folder(dir.join("wallets").join("w")),
        restore_to: None,
        net_datadir: dir.to_path_buf(),
        // The tests' guests share their folders.
        allow_network_fs: true,
        allow_fs: false,
        force_journal: false,
        threads: 1,
        signer: false,
        signer_any_transaction: false,
        options: options
            .iter()
            .chain(&[("-keypool", "5")])
            .map(|(name, value)| WalletOption {
                name: (*name).to_owned(),
                value: value.as_bytes().to_vec(),
            })
            .collect(),
        deprecated_rpc: Vec::new(),
        log: Vec::new(),
    };
    let said = Arc::new(Said::default());
    let clock = Arc::new(Clock::new(mock_time(&config)));
    let host = Arc::new(Host::new(&config, Arc::clone(&clock), said.clone()));
    let engine = Engine::start(
        process_config(&config).unwrap(),
        Arc::clone(node),
        clock,
        host,
        said.clone(),
        None,
    )
    .unwrap();
    Wallet { engine, said }
}

impl Wallet {
    fn try_call(&self, method: &str, params: &str) -> Result<Value, RpcError> {
        let call = Call {
            method: method.into(),
            user: Vec::new(),
            peer: None,
            wallet: None,
            file: None,
            params: params.into(),
        };
        let answer = self.engine.call(&call)?;
        Ok(Value::read(&answer).unwrap())
    }

    fn call(&self, method: &str, params: &str) -> Value {
        self.try_call(method, params).unwrap_or_else(|error| {
            panic!(
                "{method}: {}",
                String::from_utf8_lossy(&error.message).into_owned()
            )
        })
    }

    /// `getbalances`, in satoshis: trusted, pending, immature.
    fn balances(&self) -> [String; 3] {
        let mine = self.call("getbalances", "[]");
        let mine = mine.find_value("mine");
        ["trusted", "untrusted_pending", "immature"]
            .map(|name| String::from_utf8(mine.find_value(name).write()).unwrap())
    }

    /// A transaction of somebody else's that pays the wallet.
    fn payment(&self, value: i64, n: u8) -> Transaction {
        let address = self.call("getnewaddress", "[]");
        let params = AddressParams::by_chain_name("regtest").unwrap();
        let destination = decode_destination(address.get_str().unwrap(), params).unwrap();
        let mut transaction = spend(&[elsewhere(n)], 0, u32::from(n));
        transaction.outputs.push(TxOut {
            value,
            script_pub_key: script_for_destination(&destination),
        });
        transaction
    }
}

const NOTHING: [&str; 3] = ["0.00000000", "0.00000000", "0.00000000"];

#[test]
fn a_wallet_is_made_paid_reorganized_closed_and_opened_again() {
    let dir = TempDir::new("walletd-life").unwrap();
    let node = PlayedNode::new(3);
    let wallet = process(dir.path(), &node, &[("-walletnotify", "1")]);
    wallet.call("createwallet", r#"["w",false,false,"",false,true,true]"#);
    assert_eq!(wallet.said.take(), ["opened Some(true)"]);
    assert_eq!(wallet.balances(), NOTHING);

    // In the mempool, and then in a block. No call has to wait for the thread.
    let payment = wallet.payment(150_000, 1);
    node.submit(&payment);
    assert_eq!(
        wallet.balances(),
        ["0.00000000", "0.00150000", "0.00000000"]
    );
    node.mine(std::slice::from_ref(&payment));
    assert_eq!(
        wallet.balances(),
        ["0.00150000", "0.00000000", "0.00000000"]
    );
    assert_eq!(
        wallet.said.take(),
        ["transaction None", "transaction Some(4)"]
    );

    // The block goes, and the transaction is in the mempool again.
    node.reorganize(4, &[&[], &[]]);
    assert_eq!(
        wallet.balances(),
        ["0.00000000", "0.00150000", "0.00000000"]
    );
    node.mine(std::slice::from_ref(&payment));
    assert_eq!(
        wallet.balances(),
        ["0.00150000", "0.00000000", "0.00000000"]
    );

    wallet.said.take();
    wallet.said.fails.store(true, Ordering::SeqCst);
    let unloaded = wallet.call("unloadwallet", r#"["w",false]"#);
    assert!(unloaded.find_value("warnings").is_array());
    assert_eq!(wallet.said.take(), ["closed Some(false)"]);
    wallet.engine.stop();

    // A payment while nobody looks is found at the next start.
    let wallet_dir = dir.path().join("wallets").join("w");
    assert!(wallet_dir.join("wallet.dat").exists());
    let again = process(dir.path(), &node, &[]);
    again.engine.open().unwrap();
    assert_eq!(again.said.take(), ["opened None"]);
    assert_eq!(again.balances(), ["0.00150000", "0.00000000", "0.00000000"]);
    let another = again.payment(50_000, 2);
    again.engine.stop();
    node.mine(std::slice::from_ref(&another));
    node.mine(&[]);
    let third = process(dir.path(), &node, &[]);
    third.call("loadwallet", r#"["w"]"#);
    assert_eq!(third.balances(), ["0.00200000", "0.00000000", "0.00000000"]);
    third.engine.stop();
    // Nothing is left to say: nobody asked for the end.
    assert_eq!(third.said.take(), ["opened None"]);
}

#[test]
fn the_calls_the_edge_makes_of_its_own() {
    let dir = TempDir::new("walletd-own").unwrap();
    let node = PlayedNode::new(1);
    let wallet = process(dir.path(), &node, &[("-mocktime", "1500000000")]);
    // Before there is a wallet they do nothing to one.
    assert!(wallet.call(SYNC, "[]").is_null());
    assert!(wallet.call(MOCK_SCHEDULER, "[1]").is_null());
    wallet.call("createwallet", r#"["w",false,false,"secret"]"#);
    node.mine(&[]);
    node.mine(&[]);
    assert!(wallet.call(SYNC, "[]").is_null());
    let last = wallet.engine.process.wallet().unwrap();
    assert_eq!(last.lock().state.last_block_height(), 3);
    drop(last);

    // What a client sent.
    let payment = wallet.payment(70_000, 9);
    let sent = format!(r#"["{}"]"#, payment.txid());
    node.submit(&payment);
    assert!(wallet.call("rbw_sent", &sent).is_null());
    assert_eq!(
        wallet.balances(),
        ["0.00000000", "0.00070000", "0.00000000"]
    );
    for wrong in [r#"["00"]"#, "[1]", "[null]"] {
        assert_eq!(
            wallet.try_call("rbw_sent", wrong).unwrap_err().code,
            RpcErrorCode::InvalidParameter
        );
    }

    // The relock is the scheduler's, and what is told is the mocked clock's.
    let until = |wallet: &Wallet| {
        let info = wallet.call("getwalletinfo", "[]");
        info.find_value("unlocked_until").get_int::<i64>().unwrap()
    };
    assert_eq!(until(&wallet), 0);
    wallet.call("walletpassphrase", r#"["secret",60]"#);
    assert_eq!(until(&wallet), 1_500_000_060);
    assert!(wallet.call(SET_MOCK_TIME, "[1600000000]").is_null());
    assert_eq!(until(&wallet), 1_500_000_060);
    assert!(wallet.call(MOCK_SCHEDULER, "[60]").is_null());
    assert_eq!(until(&wallet), 0);
    wallet.call("walletpassphrase", r#"["secret",60]"#);
    assert_eq!(until(&wallet), 1_600_000_060);

    // A node that is away is Core's warmup; the arguments are Core's.
    node.lock().away = true;
    assert_eq!(
        wallet.try_call(SYNC, "[]").unwrap_err().code,
        RpcErrorCode::InWarmup
    );
    node.lock().away = false;
    assert!(wallet.try_call(SET_MOCK_TIME, "[]").is_err());
    assert!(wallet.try_call(SET_MOCK_TIME, r#"["x"]"#).is_err());
    wallet.engine.stop();
}

/// CS-031: the node drops a block that the wallet has not read. No client asks again on that error for ever, as it does
/// on Core's warmup, and what needs no chain goes on.
#[test]
fn a_wallet_that_pruning_overtook() {
    let dir = TempDir::new("walletd-overtaken").unwrap();
    let node = PlayedNode::new(3);
    let wallet = process(dir.path(), &node, &[]);
    wallet.call("createwallet", r#"["w"]"#);
    node.lock().pruned = Some(10);
    for _ in 0..20 {
        node.mine(&[]);
    }
    for (method, params) in [("getbalance", "[]"), ("getwalletinfo", "[]"), (SYNC, "[]")] {
        let error = wallet.try_call(method, params).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::WalletError, "{method}");
        assert_eq!(
            String::from_utf8_lossy(&error.message),
            "the node has pruned block 4, which this wallet has not read yet; \
             the wallet can only go on with a node that does not prune",
            "{method}"
        );
    }
    // It stays where it was, and what needs no block still works.
    let read = wallet.engine.process.wallet().unwrap();
    assert_eq!(read.lock().state.last_block_height(), 3);
    drop(read);
    wallet.call("getnewaddress", "[]");
    wallet.call("unloadwallet", r#"["w"]"#);
    wallet.engine.stop();
}

/// A wallet that is younger than what the node dropped misses nothing. Where a rescan can begin is the first block that
/// is left.
#[test]
fn a_young_wallet_on_a_pruned_node() {
    let dir = TempDir::new("walletd-young").unwrap();
    let node = PlayedNode::new(3);
    let wallet = process(dir.path(), &node, &[("-mocktime", "3000000000")]);
    wallet.call("createwallet", r#"["w"]"#);
    node.lock().pruned = Some(15);
    for _ in 0..20 {
        node.mine(&[]);
    }
    assert_eq!(wallet.balances(), NOTHING);
    let height = wallet.engine.process.wallet().unwrap();
    assert_eq!(height.lock().state.last_block_height(), 23);
    drop(height);
    let error = wallet.try_call("rescanblockchain", "[14]").unwrap_err();
    assert_eq!(
        String::from_utf8_lossy(&error.message),
        "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height."
    );
    let scanned = wallet.call("rescanblockchain", "[15]");
    let stop = scanned.find_value("stop_height");
    assert_eq!(stop.get_int::<i32>().unwrap(), 23);
    wallet.engine.stop();
}

/// A wallet of the startup whose node has not served yet is opened once it serves, as Core opens its wallets once its
/// chain is loaded (`core:src/init.cpp:1885`, `:2003-2005`).
#[test]
fn a_wallet_is_opened_once_the_node_serves() {
    let dir = TempDir::new("walletd-wait").unwrap();
    let node = PlayedNode::new(1);
    let made = process(dir.path(), &node, &[]);
    made.call("createwallet", r#"["w"]"#);
    made.call("unloadwallet", r#"["w"]"#);
    made.engine.stop();

    node.lock().away = true;
    let back = {
        let node = Arc::clone(&node);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            node.lock().away = false;
        })
    };
    let again = process(dir.path(), &node, &[]);
    again.engine.open().unwrap();
    back.join().unwrap();
    assert_eq!(again.said.take(), ["opened None"]);
    assert_eq!(again.balances(), NOTHING);
    again.engine.stop();
}

/// While the node does not serve, a call that makes or opens the wallet is Core's warmup and makes nothing (CS-072): a
/// client that tries again on any error, as corepc's `bitcoind` crate does, makes its wallet once the node serves.
#[test]
fn a_wallet_is_not_made_while_the_node_does_not_serve() {
    let dir = TempDir::new("walletd-early").unwrap();
    let node = PlayedNode::new(1);
    node.lock().away = true;
    let wallet = process(dir.path(), &node, &[]);
    for (method, params) in [
        ("createwallet", r#"["w"]"#),
        ("loadwallet", r#"["w"]"#),
        ("restorewallet", r#"["w","/nowhere"]"#),
    ] {
        let error = wallet.try_call(method, params).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::InWarmup, "{method}");
        assert_eq!(error.message, WAITING.as_bytes(), "{method}");
    }
    assert!(!dir.path().join("wallets").join("w").exists());
    assert!(wallet.said.take().is_empty());

    node.lock().away = false;
    wallet.call("createwallet", r#"["w"]"#);
    assert_eq!(wallet.said.take(), ["opened None"]);
    assert_eq!(wallet.balances(), NOTHING);
    wallet.engine.stop();
}

#[test]
fn a_wallet_that_is_not_there_is_not_opened() {
    let dir = TempDir::new("walletd-none").unwrap();
    let node = PlayedNode::new(0);
    let wallet = process(dir.path(), &node, &[]);
    assert!(wallet.engine.open().is_err());
    assert!(wallet.try_call("loadwallet", r#"["w"]"#).is_err());
    assert!(wallet.said.take().is_empty());
    let error = wallet.try_call("getbalance", "[]").unwrap_err();
    assert_eq!(error.code, RpcErrorCode::WalletNotFound);
    assert!(wallet.try_call("getblockcount", "[]").is_err());
    wallet.engine.interrupt();
    wallet.engine.stop();
}

/// CS-064: what a call asks has a limit, but for the calls that read the chain for as long as it takes.
#[test]
fn which_questions_have_a_limit() {
    let dir = TempDir::new("walletd-limit").unwrap();
    let node = PlayedNode::new(3);
    let wallet = process(dir.path(), &node, &[]);
    let asked = |method: &str, params: &str| {
        let seen = Arc::new(Mutex::new(Vec::new()));
        // Not what the follower's own thread asks meanwhile.
        let (me, notes) = (std::thread::current().id(), Arc::clone(&seen));
        node.hook(move |_, _| {
            if std::thread::current().id() == me {
                lock(&notes).push(limit::deadline().is_some());
            }
        });
        wallet.call(method, params);
        node.unhook();
        std::mem::take(&mut *lock(&seen))
    };
    for (method, params) in [
        ("createwallet", r#"["w"]"#),
        ("unloadwallet", r#"["w"]"#),
        ("loadwallet", r#"["w"]"#),
        ("rescanblockchain", "[]"),
        ("getbalances", "[]"),
        ("listunspent", "[]"),
    ] {
        let limited = asked(method, params);
        let is_long =
            method != "unloadwallet" && (OPENING.contains(&method) || LONG.contains(&method));
        assert_eq!(limited.contains(&false), is_long, "{method}: {limited:?}");
    }
    wallet.engine.stop();
}
