//! The binary with a launcher, an asking process and a node played by the test: its start, the questions, what it
//! tells the launcher, its end, and what it does when one of them is not what it should be.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use rbw_chainlink::limit;
use rbw_chainlink::{BlockHash, ChainClient, ChainSource, OutPoint, QueryError, Txid, WalletChain};
use rbw_ipc::{
    BUILD_IDENTITY, CHILD_FRAME_LIMIT, Chain, ChainConfig, Hello, Message, MessageReader, NodeLink,
    PROTOCOL_VERSION, RecvError, Role, write_message, write_worker_link,
};
use rbw_json::Value;
use rbw_testkit::Answer;

use common::{GENESIS, GENESIS_COINBASE, Node, PATIENCE, hash};

const GENESIS_TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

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
        let child = Command::new(env!("CARGO_BIN_EXE_rbw-chain"))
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
            Message::Hello(hello) => hello.check(Role::Chain, BUILD_IDENTITY).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    /// A process that follows the node behind a socket.
    fn following(chain: Chain, path: PathBuf) -> Self {
        let mut process = Self::start();
        process.greet();
        process.send(&Message::ChainConfig(ChainConfig {
            chain,
            node: NodeLink::Unix { path },
        }));
        process
    }

    fn of(node: &Node) -> Self {
        Self::following(Chain::Regtest, node.socket())
    }

    /// A process that asks it.
    fn asker(&self, peer: Role) -> ChainClient {
        let (ours, theirs) = UnixStream::pair().unwrap();
        write_worker_link(&self.launcher, peer, theirs).unwrap();
        ChainClient::new(ours).unwrap()
    }

    fn next(&mut self) -> Message {
        self.reader.read_message(Some(PATIENCE)).unwrap()
    }

    /// That it says nothing for a while.
    fn assert_silent(&mut self) {
        let heard = self.reader.read_message(Some(Duration::from_millis(300)));
        assert!(matches!(heard, Err(RecvError::TimedOut)), "{heard:?}");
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

    fn stop(&mut self) {
        self.send(&Message::Shutdown);
        assert_eq!(self.end(), (true, String::new()));
    }
}

/// Asks until the answer is this one, which a process that has just started needs a moment for.
fn until<T: PartialEq + std::fmt::Debug>(want: &T, mut ask: impl FnMut() -> T) {
    let start = Instant::now();
    loop {
        let got = ask();
        if got == *want {
            return;
        }
        assert!(start.elapsed() < PATIENCE, "{got:?}, not {want:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn it_answers_until_it_is_told_to_stop() {
    let node = Node::with_blocks(3);
    {
        let mut state = node.chain.lock();
        let txid = GENESIS_TXID.to_owned();
        state
            .transactions
            .insert(txid.clone(), GENESIS_COINBASE.into());
        state.blocks_of.insert(txid.clone(), GENESIS.into());
        state.coins.insert((txid, 1), "0.50000000".into());
    }
    let mut process = Process::of(&node);
    let util = process.asker(Role::Util);
    let wallet = process.asker(Role::Wallet);
    let tip = hash(&node.chain.tip());
    for asker in [&util, &wallet] {
        assert_eq!(asker.best_hash(), Ok(tip));
        assert_eq!(asker.hash_at(2), Ok(Some(hash(&node.chain.at(2)))));
        assert_eq!(asker.hash_at(4), Ok(None));
        let header = asker.header(&tip).unwrap().unwrap();
        assert_eq!((header.height, header.tx_count), (Some(3), 1));
        assert!(header.is_active());
        assert_eq!(asker.header(&hash(&"ab".repeat(32))), Ok(None));
        let block = asker.raw_block(&tip).unwrap();
        assert_eq!(block.bytes(), node.chain.block(&node.chain.tip()).raw);
        assert_eq!(block.txids().unwrap().len(), 1);
        let txid = Txid::from_hex(GENESIS_TXID).unwrap();
        let outputs = [0, 1].map(|vout| OutPoint { txid, vout });
        let coins = asker.coins(&outputs, false).unwrap();
        assert!(coins[0].is_none());
        assert_eq!(coins[1].as_ref().unwrap().value, 50_000_000);
        let transaction = asker.raw_transaction(&txid).unwrap().unwrap();
        assert_eq!(transaction.output_count(), 1);
        assert_eq!(asker.transaction_block(&txid), Ok(Some(hash(GENESIS))));
        let other = Txid::from_hex(&"cd".repeat(32)).unwrap();
        assert_eq!(asker.raw_transaction(&other), Ok(None));
        assert_eq!(asker.transaction_block(&other), Ok(None));
    }
    // A block is asked of the node once, whoever asks.
    assert_eq!(node.asked("getblock"), 1);
    process.stop();
    assert_eq!(
        util.best_hash(),
        Err(QueryError::Failed("rbw-chain has stopped".into()))
    );
}

/// What the node answers in words of its own does not go on to who asked.
#[test]
fn an_error_of_the_node_is_not_repeated() {
    let node = Node::with_blocks(1);
    let mut process = Process::of(&node);
    let util = process.asker(Role::Util);
    let tip = hash(&node.chain.tip());
    for (code, text, want) in [
        (-5, "Block not found", QueryError::BlockUnknown),
        (
            -1,
            "Block not available (pruned data)",
            QueryError::BlockPruned,
        ),
        (
            -1,
            "Block not available (not fully downloaded)",
            QueryError::BlockUnavailable,
        ),
    ] {
        node.chain.lock().refused.insert(tip.to_hex(), (code, text));
        assert_eq!(util.raw_block(&tip), Err(want));
    }
    node.fake.on(
        "getblock",
        Answer::error(-1, "c0ffee at /home/operator/blocks"),
    );
    match util.raw_block(&tip) {
        Err(QueryError::Failed(text)) => {
            assert!(
                !text.contains("c0ffee") && !text.contains("operator"),
                "{text}"
            );
            assert!(!text.contains(&tip.to_hex()[..8]), "{text}");
        }
        other => panic!("{other:?}"),
    }
    process.stop();
}

/// A tip is told once for each block that is connected; a new warning once.
#[test]
fn the_launcher_hears_of_tips_and_warnings() {
    let node = Node::with_blocks(2);
    let mut process = Process::of(&node);
    let util = process.asker(Role::Util);
    until(&Ok(hash(&node.chain.tip())), || util.best_hash());
    // The tip it found is not news. The watcher has looked once when it waits for the next block.
    let start = Instant::now();
    while node.asked("waitforblockheight") == 0 {
        assert!(start.elapsed() < PATIENCE, "the watcher does not wait");
        std::thread::sleep(Duration::from_millis(5));
    }
    process.assert_silent();

    let mined = node.chain.mine(2);
    for (n, block) in mined.iter().enumerate() {
        match process.next() {
            Message::ChainTip {
                hash,
                height,
                initial_download,
            } => {
                assert_eq!(hash.as_str(), block);
                assert_eq!((height as usize, initial_download), (3 + n, false));
            }
            other => panic!("{other:?}"),
        }
    }
    {
        let mut state = node.chain.lock();
        state.initial_download = true;
        state.warnings = vec!["Unknown new rules activated (versionbit 28)".into()];
    }
    node.chain.mine(1);
    let mut heard = [process.next(), process.next()];
    heard.sort_by_key(Message::tag);
    assert!(
        matches!(
            &heard[0],
            Message::ChainTip {
                height: 5,
                initial_download: true,
                ..
            }
        ),
        "{heard:?}"
    );
    assert!(
        matches!(&heard[1], Message::ChainWarning { text } if text.ends_with("(versionbit 28)")),
        "{heard:?}"
    );
    process.assert_silent();
    process.stop();
}

/// The node is another network's: one warning, and nothing it knows is told to anybody.
#[test]
fn a_node_of_another_network_is_not_followed() {
    let node = Node::with_blocks(1);
    let mut process = Process::following(Chain::Main, node.socket());
    let util = process.asker(Role::Util);
    assert_eq!(util.best_hash(), Err(QueryError::NotServing));
    assert_eq!(
        process.next(),
        Message::Warning {
            text: "rbw-chain: the node on the link is of another network: not followed".into()
        }
    );
    assert_eq!(util.hash_at(0), Err(QueryError::NotServing));
    node.chain.mine(1);
    process.assert_silent();
    process.stop();
}

/// Not only its genesis block but its name is looked at.
#[test]
fn a_node_with_another_name_is_of_another_network() {
    let node = Node::with_blocks(1);
    node.fake.on(
        "getblockchaininfo",
        Answer::result(format!(
            "{{\"bestblockhash\":\"{GENESIS}\",\"blocks\":0,\"chain\":\"signet\",\"headers\":0,\
             \"initialblockdownload\":false,\"pruned\":false,\"warnings\":[]}}"
        )),
    );
    let mut process = Process::of(&node);
    let util = process.asker(Role::Util);
    assert_eq!(util.best_hash(), Err(QueryError::NotServing));
    process.stop();
}

/// The node goes away and another comes back in its place: that one is looked at again before it is believed.
#[test]
fn a_node_that_goes_away() {
    let node = Node::with_blocks(1);
    let mut process = Process::of(&node);
    let util = process.asker(Role::Util);
    until(&Ok(hash(&node.chain.tip())), || util.best_hash());
    node.go_away();
    assert_eq!(util.best_hash(), Err(QueryError::NotServing));
    node.come_back();
    until(&Ok(hash(&node.chain.tip())), || util.best_hash());

    // Nothing serves at all.
    let mut alone = Process::following(Chain::Regtest, node.socket().with_extension("none"));
    let asker = alone.asker(Role::Util);
    assert_eq!(asker.best_hash(), Err(QueryError::NotServing));
    alone.stop();
    process.stop();
}

/// A question that the node keeps waiting does not keep the process from its end: it is answered that it stops.
#[test]
fn the_end_does_not_wait_for_the_node() {
    let node = Node::with_blocks(1);
    let mut process = Process::of(&node);
    let util = process.asker(Role::Util);
    until(&Ok(hash(&node.chain.tip())), || util.best_hash());
    node.fake
        .inject(rbw_testkit::Fault::WorkQueueFull, u32::MAX);
    let asking = {
        let util = util.clone();
        std::thread::spawn(move || util.hash_at(1))
    };
    std::thread::sleep(Duration::from_millis(100));
    process.send(&Message::Shutdown);
    assert_eq!(process.end(), (true, String::new()));
    let answer = asking.join().unwrap();
    // Which of the two depends on whether it was read before the end.
    assert!(
        answer == Err(QueryError::Interrupted)
            || answer == Err(QueryError::Failed("rbw-chain has stopped".into())),
        "{answer:?}"
    );
    node.fake.clear_faults();
}

/// The launcher goes away: the same as `shutdown`.
#[test]
fn the_end_of_the_channel_is_the_end() {
    let node = Node::with_blocks(1);
    let mut process = Process::of(&node);
    let _util = process.asker(Role::Util);
    process.launcher.shutdown(std::net::Shutdown::Both).unwrap();
    assert_eq!(process.end(), (true, String::new()));
    // At every step of the start.
    let mut early = Process::start();
    early.launcher.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(!early.end().0);
    let mut greeted = Process::start();
    greeted.greet();
    greeted.stop();
    let mut configured = Process::of(&node);
    configured.stop();
}

/// An asker that goes away or sends something that is no question is the end of its link and of nothing else.
#[test]
fn a_broken_link_is_dropped() {
    let node = Node::with_blocks(1);
    let mut process = Process::of(&node);
    let gone = process.asker(Role::Wallet);
    gone.close();
    let (broken, theirs) = UnixStream::pair().unwrap();
    write_worker_link(&process.launcher, Role::Wallet, theirs).unwrap();
    std::io::Write::write_all(&mut &broken, b"\xff\xff\xff\xff").unwrap();
    // It is closed.
    let mut end = Vec::new();
    broken.set_read_timeout(Some(PATIENCE)).unwrap();
    assert_eq!((&broken).read_to_end(&mut end).unwrap(), 0);
    let util = process.asker(Role::Util);
    until(&Ok(hash(&node.chain.tip())), || util.best_hash());
    process.send(&Message::Shutdown);
    assert_eq!(
        process.end(),
        (
            true,
            "all error rbw-chain: link to wallet: a frame is longer than the limit\n".to_owned()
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
            log.starts_with("all error rbw-chain: control channel: "),
            "{log}"
        );
        // It said nothing.
        assert!(matches!(
            process.reader.read_message(Some(PATIENCE)),
            Err(RecvError::Closed)
        ));
    }
}

/// Messages that are not next in the start, a link without its socket, and a link to who has nothing to ask.
#[test]
fn a_wrong_message_ends_the_process() {
    let node = Node::with_blocks(0);
    let config = || {
        Message::ChainConfig(ChainConfig {
            chain: Chain::Regtest,
            node: NodeLink::Unix {
                path: node.socket(),
            },
        })
    };
    let link = |p: &Process, peer: Role| {
        let (_kept, link) = UnixStream::pair().unwrap();
        write_worker_link(&p.launcher, peer, link).unwrap();
    };
    for what in 0..6 {
        let mut process = Process::start();
        process.greet();
        match what {
            0 => process.send(&Message::NodeServing),
            1 => link(&process, Role::Util),
            2 => {
                process.send(&config());
                process.send(&config());
            }
            3 => {
                process.send(&config());
                process.send(&Message::WorkerLink { peer: Role::Util });
            }
            4 => {
                process.send(&config());
                link(&process, Role::Edge);
            }
            _ => {
                process.send(&config());
                link(&process, Role::Chain);
            }
        }
        let (success, log) = process.end();
        assert!(!success, "{what}");
        assert!(log.starts_with("all error rbw-chain: "), "{what}: {log}");
    }
}

/// Nothing of a question is in the log, whatever becomes of it (`spec/06` SE-001, SE-015).
#[test]
fn the_log_says_nothing_of_the_questions() {
    let node = Node::with_blocks(1);
    let mut process = Process::of(&node);
    let util = process.asker(Role::Util);
    for method in [
        "getblock",
        "getblockheader",
        "getrawtransaction",
        "gettxout",
    ] {
        node.fake.on(method, Answer::result("{\"c0ffee\":1}"));
    }
    let asked = BlockHash::from_bytes([0xc0; 32]);
    let txid = Txid::from_bytes([0xc0; 32]);
    let output = OutPoint { txid, vout: 1 };
    let errors = [
        util.raw_block(&asked).unwrap_err(),
        util.header(&asked).unwrap_err(),
        util.raw_transaction(&txid).unwrap_err(),
        util.transaction_block(&txid).unwrap_err(),
        util.coins(&[output], true).unwrap_err(),
    ];
    for error in errors {
        let text = error.to_string();
        assert!(!text.contains("c0"), "{text}");
    }
    process.stop();
}

/// A wallet process asks more than the others, and waits for the next block.
#[test]
fn a_wallet_process_asks() {
    let node = Node::with_blocks(2);
    let mut process = Process::of(&node);
    let wallet = process.asker(Role::Wallet);
    let util = process.asker(Role::Util);
    until(&Ok(2), || wallet.state().map(|state| state.blocks));
    assert_eq!(
        util.state(),
        Err(QueryError::Failed("not a question".into()))
    );
    let tip = wallet.best_hash().unwrap();
    assert_eq!(
        wallet.max_time(&tip),
        Ok(Some(i64::from(node.chain.block(&node.chain.tip()).time)))
    );
    // It is there at once for who knows less, and comes when there is one.
    let long = Duration::from_secs(50);
    let genesis = wallet.hash_at(0).unwrap().unwrap();
    let start = Instant::now();
    wallet.wait_for_tip(&genesis, long).unwrap();
    let waiting = {
        let wallet = wallet.clone();
        std::thread::spawn(move || wallet.wait_for_tip(&tip, long))
    };
    let mined = node.chain.mine(1);
    waiting.join().unwrap().unwrap();
    assert!(start.elapsed() < long);
    let tip = wallet.best_hash().unwrap();
    assert_eq!(tip.to_hex(), mined[0]);
    // A wait with nothing to come ends.
    wallet
        .wait_for_tip(&tip, Duration::from_millis(20))
        .unwrap();
    // Nor does one hold the process up.
    let waiting = std::thread::spawn(move || wallet.wait_for_tip(&tip, long));
    std::thread::sleep(Duration::from_millis(50));
    process.send(&Message::Shutdown);
    let (success, _) = process.end();
    assert!(success);
    let _ = waiting.join().unwrap();
    assert!(start.elapsed() < long);
}

/// The greatest times, over more blocks than a batch has, with times that go back, and over reorgs.
#[test]
fn the_greatest_times() {
    let node = Node::with_blocks(2100);
    let mut process = Process::of(&node);
    let wallet = process.asker(Role::Wallet);
    until(&Ok(2100), || wallet.state().map(|state| state.blocks));
    let time = |hash: &str| i64::from(node.chain.block(hash).time);
    let max_time = |hash: &str| wallet.max_time(&common::hash(hash)).unwrap();
    let first = |time, height| {
        wallet
            .first_at_least(time, height)
            .unwrap()
            .map(|hash| hash.to_hex())
    };
    let tip = node.chain.tip();
    assert_eq!(max_time(&tip), Some(time(&tip)));
    let start = time(&node.chain.at(0));
    // A second to each block.
    assert_eq!(first(0, 0), Some(node.chain.at(0)));
    assert_eq!(first(start + 1500, 0), Some(node.chain.at(1500)));
    assert_eq!(first(start + 1500, 1700), Some(node.chain.at(1700)));
    assert_eq!(first(start + 2100, 2100), Some(tip.clone()));
    assert_eq!(first(start + 2101, 0), None);
    assert_eq!(first(0, 2101), None);

    // A block that is older than those before it.
    let last = u32::try_from(time(&tip)).unwrap();
    let old = node.chain.mine_at(last - 100);
    assert_eq!(max_time(&old), Some(i64::from(last)));
    assert_eq!(first(i64::from(last), 2101), Some(old.clone()));
    // And one from the future, which those after it are not.
    let future = node.chain.mine_at(last + 5000);
    let after = node.chain.mine_at(last + 1);
    assert_eq!(max_time(&after), Some(i64::from(last) + 5000));
    assert_eq!(first(i64::from(last) + 1, 0), Some(future.clone()));

    // Another branch: what left the chain keeps its time, and is found no more.
    let branch = node.chain.branch(&node.chain.at(2090), 30, 7);
    node.chain.activate(&branch[29]);
    assert_eq!(max_time(&branch[29]), Some(time(&branch[29])));
    assert_eq!(max_time(&after), Some(i64::from(last) + 5000));
    assert_eq!(max_time(&old), Some(i64::from(last)));
    assert_eq!(first(start + 2095, 0), Some(branch[4].clone()));
    assert_eq!(first(i64::from(last) + 5000, 0), None);
    // A shorter chain.
    node.chain.activate(&branch[2]);
    assert_eq!(first(start + 2095, 0), None);
    assert_eq!(first(start + 2093, 0), Some(branch[2].clone()));
    assert_eq!(max_time(&branch[29]), Some(time(&branch[29])));
    // Nothing is known of what the node does not know.
    assert_eq!(max_time(&"ab".repeat(32)), None);
    process.stop();
}

/// Waits until the watcher waits for the next block and has asked nothing for a while, and forgets what was asked until
/// then. Until the next block it asks only `waitforblockheight`, `getblockchaininfo` and `getbestblockhash`.
fn settle(node: &Node) {
    let start = Instant::now();
    let mut waits = false;
    loop {
        std::thread::sleep(Duration::from_millis(50));
        let taken = node.fake.take_requests();
        if waits && taken.is_empty() {
            return;
        }
        waits |= taken
            .iter()
            .any(|request| request.method.as_deref() == Some("waitforblockheight"));
        assert!(start.elapsed() < PATIENCE, "the watcher does not settle");
    }
}

/// What was asked of the node about blocks since the last look: each call of a batch on its own, the raw headers apart
/// from the others, and how many batches. Not what the watcher asks while it waits.
fn cost(node: &Node) -> BTreeMap<String, usize> {
    let name = |method: &str, params: &Value| {
        if method == "getblockheader" && params.at(1).is_false() {
            "getblockheader raw".to_owned()
        } else {
            method.to_owned()
        }
    };
    let mut names = Vec::new();
    for request in node.fake.take_requests() {
        match &request.method {
            Some(method) => {
                let params = request
                    .params
                    .as_ref()
                    .map(|params| Value::read(params).unwrap());
                names.push(name(method, &params.unwrap_or_else(Value::array)));
            }
            None => {
                let batch = Value::read(&request.body).unwrap();
                for call in batch.get_values().unwrap() {
                    let method = call.find_value("method").get_str().unwrap();
                    names.push(name(method, call.find_value("params")));
                }
                names.push("batch".to_owned());
            }
        }
    }
    let mut cost = BTreeMap::new();
    for name in names {
        if ![
            "getbestblockhash",
            "getblockchaininfo",
            "waitforblockheight",
        ]
        .contains(&name.as_str())
        {
            *cost.entry(name).or_default() += 1;
        }
    }
    cost
}

/// What a wallet process asks to go from its last block to the node's best, as `rbw-walletd` asks it: the best block, the
/// way to it from the chain the process has walked, and the blocks.
fn catch_up(wallet: &ChainClient, mut last: BlockHash, mut height: u32) {
    loop {
        let best = wallet.best_hash().unwrap();
        if best == last {
            return;
        }
        let ancestors = wallet.ancestors(&best, height, 7).unwrap().unwrap();
        assert_eq!(ancestors[0].hash, last);
        for ancestor in &ancestors[1..] {
            let block = wallet.raw_block(&ancestor.hash).unwrap();
            assert_eq!(block.prev(), last);
            last = ancestor.hash;
            height += 1;
        }
    }
}

/// Wallets that follow the same blocks cost the node what one does (`spec/04` CS-005, CS-008): each block is read once,
/// and so is the way to it. Only the best block is asked for by each of them.
#[test]
fn several_wallets_cost_the_node_as_one() {
    let node = Node::with_blocks(10);
    let mut process = Process::of(&node);
    let wallets: Vec<ChainClient> = (0..6).map(|_| process.asker(Role::Wallet)).collect();
    until(&Ok(10), || wallets[0].state().map(|state| state.blocks));
    // The watcher has found the tip, which is no news, and waits for the next block.
    settle(&node);
    let mut costs = Vec::new();
    // The first time the process walks the chain from the genesis block on.
    for wallets in [&wallets[..1], &wallets[..1], &wallets[..], &wallets[..3]] {
        let (last, height) = (hash(&node.chain.tip()), node.chain.lock().active.len() - 1);
        let mined = node.chain.mine(20);
        for _ in &mined {
            assert!(matches!(process.next(), Message::ChainTip { .. }));
        }
        settle(&node);
        std::thread::scope(|scope| {
            for wallet in wallets {
                scope.spawn(move || catch_up(wallet, last, u32::try_from(height).unwrap()));
            }
        });
        costs.push(cost(&node));
    }
    // Twenty blocks, and the way to them: the best block's header, then their hashes and raw headers, in a batch each.
    let one = BTreeMap::from([
        ("batch".to_owned(), 2),
        ("getblock".to_owned(), 20),
        ("getblockhash".to_owned(), 20),
        ("getblockheader".to_owned(), 1),
        ("getblockheader raw".to_owned(), 20),
    ]);
    assert_eq!(costs[1], one, "one wallet");
    assert_eq!(costs[2], one, "six wallets");
    assert_eq!(costs[3], one, "three wallets");
    process.stop();
}

/// A block's ancestors, from the chain the process has walked: what is above a block, a reorganization in the middle of
/// the walk, a block that left the chain, a tip that goes down, and a block the node does not know.
#[test]
fn the_ancestors_of_a_block() {
    let node = Node::with_blocks(30);
    let mut process = Process::of(&node);
    let wallet = process.asker(Role::Wallet);
    until(&Ok(30), || wallet.state().map(|state| state.blocks));
    let ancestors = |block: &str, from, count| -> Option<Vec<String>> {
        let list = wallet.ancestors(&hash(block), from, count).unwrap()?;
        Some(list.iter().map(|ancestor| ancestor.hash.to_hex()).collect())
    };
    let active = |heights: std::ops::RangeInclusive<usize>| -> Vec<String> {
        heights.map(|height| node.chain.at(height)).collect()
    };
    let tip = node.chain.tip();
    // A block is its own ancestor at its height, and nothing above it is.
    assert_eq!(ancestors(&tip, 28, 7), Some(active(28..=30)));
    assert_eq!(ancestors(&tip, 31, 7), Some(Vec::new()));
    assert_eq!(ancestors(&tip, 0, 2), Some(active(0..=1)));
    assert_eq!(ancestors(&tip, 5, 0), Some(Vec::new()));
    assert_eq!(ancestors(&node.chain.at(10), 4, 7), Some(active(4..=10)));
    // With their greatest times: a second more for each block.
    let all = wallet.ancestors(&hash(&tip), 0, 1000).unwrap().unwrap();
    assert_eq!(all.len(), 31);
    for (height, ancestor) in all.iter().enumerate() {
        let block = node.chain.at(height);
        assert_eq!(ancestor.max_time, i64::from(node.chain.block(&block).time));
    }
    // What the process has walked costs the node nothing.
    settle(&node);
    assert_eq!(ancestors(&node.chain.at(17), 12, 7), Some(active(12..=17)));
    assert_eq!(ancestors(&tip, 25, 7), Some(active(25..=30)));
    assert_eq!(cost(&node), BTreeMap::new());

    // Ten blocks more, and another branch from 35 on while they are walked: between their hashes and their headers.
    let old = node.chain.mine(10);
    for _ in &old {
        assert!(matches!(process.next(), Message::ChainTip { .. }));
    }
    settle(&node);
    let branch = node.chain.branch(&node.chain.at(35), 10, 7);
    let tip = branch.last().unwrap().clone();
    let moved = tip.clone();
    node.chain
        .before("getblockheader", 2, move |chain| chain.activate(&moved));
    // What is said of the old tip is of its chain, or nothing; never of the other branch.
    let of_old = ancestors(&old[9], 30, 11);
    assert!(
        of_old.is_none() || of_old == Some([active(30..=30), old.clone()].concat()),
        "{of_old:?}"
    );
    // The new tip's are its own, and so are those of a block of the branch, after the process has read on.
    let new = [active(30..=35), branch.clone()].concat();
    assert_eq!(ancestors(&tip, 30, 16), Some(new.clone()));
    assert_eq!(ancestors(&branch[3], 33, 16), Some(new[3..10].to_vec()));
    // The old tip is no longer of the active chain, and the process now holds what is.
    assert_eq!(ancestors(&old[9], 30, 11), None);
    assert_eq!(ancestors(&old[5], 31, 9), None);
    // Below the branch the chains are one.
    assert_eq!(ancestors(&old[2], 31, 9), Some(old[..3].to_vec()));
    assert_eq!(ancestors(&old[0], 31, 5), Some(vec![old[0].clone()]));

    // A tip that goes down: what is said of a block of the branch does not change.
    node.chain.activate(&branch[1]);
    assert_eq!(ancestors(&branch[1], 30, 16), Some(new[..8].to_vec()));
    assert_eq!(ancestors(&tip, 44, 2), Some(new[14..].to_vec()));
    // A block the node does not know.
    assert_eq!(ancestors(&"ab".repeat(32), 0, 7), None);
    process.stop();
}

/// `spec/04` CS-064, CS-080: a question ends by its asker's deadline whatever the node does, also when it waits for what
/// another one reads. One without a deadline goes on, and the others are answered meanwhile.
#[test]
fn a_question_ends_by_its_askers_deadline() {
    let node = Node::with_blocks(10);
    let mut process = Process::of(&node);
    let wallet = process.asker(Role::Wallet);
    until(&Ok(10), || wallet.state().map(|state| state.blocks));
    settle(&node);
    let tip = hash(&node.chain.tip());
    let (entered, is_in) = channel();
    let (go, gate) = channel::<()>();
    node.chain.before("getblockheader", 1, move |_| {
        entered.send(()).unwrap();
        // The sender is gone when the test has failed.
        let _ = gate.recv();
    });
    let within = |time: Duration| Instant::now().checked_add(time).unwrap();
    std::thread::scope(|scope| {
        // It goes with this closure, also when an assertion fails: the thread below ends then.
        let go = go;
        // It reads on in the walked chain, and holds it.
        let long = scope.spawn(|| limit::at_length(|| wallet.ancestors(&tip, 0, 100)));
        is_in.recv().unwrap();
        let began = Instant::now();
        limit::by(within(Duration::from_millis(300)), || {
            let late = wallet.ancestors(&tip, 0, 100);
            assert_eq!(late, Err(QueryError::Late));
        });
        assert!(began.elapsed() < limit::USUAL);
        assert_eq!(wallet.best_hash(), Ok(tip));
        assert!(!long.is_finished());
        go.send(()).unwrap();
        assert_eq!(long.join().unwrap().unwrap().unwrap().len(), 11);
    });
    // One that the node itself does not answer.
    let (go, gate) = channel::<()>();
    node.chain.before("getmempoolinfo", 1, move |_| {
        let _ = gate.recv();
    });
    limit::by(within(Duration::from_millis(300)), || {
        assert_eq!(wallet.policy().map(|_| ()), Err(QueryError::Late));
    });
    drop(go);
    until(&Ok(10), || wallet.state().map(|state| state.blocks));
    process.stop();
}
