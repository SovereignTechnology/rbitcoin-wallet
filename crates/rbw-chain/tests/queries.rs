//! The typed queries against a fake node.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rbw_chain::{Chain, ChainError, OutPoint, Txid};
use rbw_coreutil::try_parse_hex;
use rbw_nodelink::{LinkError, Urgency};
use rbw_testkit::{Answer, Fault};

use common::{GENESIS, GENESIS_COINBASE, Node, bulk, hash};

const GENESIS_TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

/// The parameters of the last request.
fn last_params(node: &Node) -> String {
    let request = node.fake.requests().pop().unwrap();
    String::from_utf8(request.params.unwrap()).unwrap()
}

#[test]
fn the_tip_and_its_headers() {
    let node = Node::with_blocks(3);
    let chain = node.connect();
    let tip = chain.best_hash(bulk()).unwrap();
    assert_eq!(tip.to_hex(), node.chain.tip());
    let header = chain.header(&tip, bulk()).unwrap().unwrap();
    assert_eq!(header.hash, tip);
    assert_eq!(header.height, Some(3));
    assert_eq!(header.confirmations, 1);
    assert_eq!(header.prev.unwrap().to_hex(), node.chain.at(2));
    assert_eq!(header.bytes, node.chain.block(&node.chain.tip()).raw[..80]);
    assert_eq!((header.chain_work[31], header.tx_count), (8, 1));
    assert_eq!(last_params(&node), format!("[\"{}\",true]", tip.to_hex()));

    let genesis = chain.header(&hash(GENESIS), bulk()).unwrap().unwrap();
    assert_eq!((genesis.prev, genesis.height), (None, Some(0)));
    // Off the active chain.
    let stale = node.chain.branch(&node.chain.at(1), 1, 9);
    let header = chain.header(&hash(&stale[0]), bulk()).unwrap().unwrap();
    assert!(!header.is_active());
    assert_eq!(header.height, Some(2));
    // Unknown: no error (`spec/04` CS-024).
    assert_eq!(chain.header(&hash(&"ab".repeat(32)), bulk()).unwrap(), None);
    // Any other error of the node is one.
    node.fake
        .on("getblockheader", Answer::error(-1, "something else"));
    let error = chain.header(&tip, bulk()).unwrap_err();
    let kept = error.link().unwrap().node_error().unwrap();
    assert_eq!((kept.code(), kept.message()), (-1, &b"something else"[..]));
}

#[test]
fn hashes_by_height() {
    let node = Node::with_blocks(3);
    let chain = node.connect();
    assert_eq!(chain.hash_at(0, bulk()).unwrap().unwrap().to_hex(), GENESIS);
    assert_eq!(
        chain.hash_at(3, bulk()).unwrap().unwrap().to_hex(),
        node.chain.tip()
    );
    assert_eq!(chain.hash_at(4, bulk()).unwrap(), None);
    node.taken();
    let hashes = chain.hashes_at(2..6, bulk()).unwrap();
    assert_eq!(
        hashes,
        [
            Some(hash(&node.chain.at(2))),
            Some(hash(&node.chain.at(3))),
            None,
            None
        ]
    );
    let unknown = hash(&"ab".repeat(32));
    let headers = chain
        .headers(&[hash(&node.chain.at(2)), unknown], bulk())
        .unwrap();
    assert_eq!(
        headers[0].as_ref().unwrap().as_ref().unwrap().height,
        Some(2)
    );
    assert_eq!(headers[1], Ok(None));
    assert_eq!(node.taken(), ["batch", "batch"], "one request each");
    // Every height there is: refused before anything is built.
    assert_eq!(
        chain.hashes_at(0..u32::MAX, bulk()).unwrap_err(),
        ChainError::Link(LinkError::BatchTooLarge)
    );
    assert_eq!(chain.hashes_at(5..5, bulk()).unwrap(), []);
    assert!(node.taken().is_empty());
}

#[test]
fn chain_info_is_asked_for_each_time() {
    let node = Node::with_blocks(2);
    let chain = node.connect();
    let info = chain.info(bulk()).unwrap();
    assert_eq!(info.chain, "regtest");
    assert_eq!((info.blocks, info.headers), (2, 2));
    assert_eq!(info.best.to_hex(), node.chain.tip());
    assert!(!info.initial_download && !info.pruned);
    assert_eq!((info.prune_height, info.warnings.len()), (None, 0));

    node.fake.on(
        "getblockchaininfo",
        Answer::result(format!(
            "{{\"bestblockhash\":\"{GENESIS}\",\"blocks\":7,\"chain\":\"main\",\"headers\":9,\
             \"initialblockdownload\":true,\"pruned\":true,\"pruneheight\":5,\
             \"verificationprogress\":0.5,\"warnings\":[\"one\",\"two \\\"2\\\"\"]}}"
        )),
    );
    let info = chain.info(bulk()).unwrap();
    assert!(info.initial_download && info.pruned);
    // 5 is the last height the node dropped.
    assert_eq!(info.prune_height, Some(6));
    assert_eq!(info.warnings, ["one", "two \"2\""]);
    for bad in [
        "{}",
        "null",
        "[]",
        "{\"bestblockhash\":\"\",\"blocks\":7,\"chain\":\"main\",\"headers\":9,\
         \"initialblockdownload\":true,\"pruned\":true,\"warnings\":[]}",
        &format!(
            "{{\"bestblockhash\":\"{GENESIS}\",\"blocks\":7,\"chain\":\"main\",\"headers\":9,\
             \"initialblockdownload\":true,\"pruned\":true,\"warnings\":[1]}}"
        ),
    ] {
        node.fake.on("getblockchaininfo", Answer::result(bad));
        assert_eq!(
            chain.info(bulk()).unwrap_err(),
            ChainError::Malformed("getblockchaininfo"),
            "{bad}"
        );
    }
}

#[test]
fn raw_blocks_are_checked_and_kept() {
    let node = Node::with_blocks(3);
    let chain = node.connect();
    let want = node.chain.block(&node.chain.at(2));
    let block = chain.raw_block(&hash(&want.hash), bulk()).unwrap();
    assert_eq!(block.bytes(), want.raw);
    assert_eq!(block.hash().to_hex(), want.hash);
    assert_eq!(block.prev().to_hex(), node.chain.at(1));
    assert_eq!(last_params(&node), format!("[\"{}\",0]", want.hash));
    assert!(chain.cached_bytes() > want.raw.len());
    // The second time it is not asked for, whatever became of it at the node.
    node.taken();
    node.chain
        .lock()
        .refused
        .insert(want.hash.clone(), (-1, "Block not available (pruned data)"));
    assert_eq!(chain.raw_block(&hash(&want.hash), bulk()).unwrap(), block);
    assert_eq!(
        chain.clone().raw_block(block.hash(), bulk()).unwrap(),
        block
    );
    assert!(node.taken().is_empty());

    // Without a cache it is.
    let uncached = Chain::with_cache_limit(node.link(), 0);
    assert_eq!(
        uncached.raw_block(block.hash(), bulk()).unwrap_err(),
        ChainError::BlockPruned
    );
    assert_eq!(uncached.cached_bytes(), 0);
}

#[test]
fn a_block_the_node_cannot_give() {
    let node = Node::with_blocks(1);
    let chain = node.connect();
    let tip = hash(&node.chain.tip());
    for (code, text, want) in [
        (-5, "Block not found", ChainError::BlockUnknown),
        (
            -1,
            "Block not available (pruned data)",
            ChainError::BlockPruned,
        ),
        (
            -1,
            "Block not available (not fully downloaded)",
            ChainError::BlockUnavailable,
        ),
    ] {
        node.chain.lock().refused.insert(tip.to_hex(), (code, text));
        assert_eq!(chain.raw_block(&tip, bulk()).unwrap_err(), want, "{text}");
    }
    // Another text is kept as it is.
    node.fake.on("getblock", Answer::error(-1, "disk on fire"));
    let error = chain.raw_block(&tip, bulk()).unwrap_err();
    let kept = error.link().unwrap().node_error().unwrap();
    assert_eq!((kept.code(), kept.message()), (-1, &b"disk on fire"[..]));
    assert_eq!(chain.cached_bytes(), 0, "nothing of it was kept");
}

#[test]
fn a_block_that_is_not_the_one_asked_for() {
    let node = Node::with_blocks(2);
    let chain = node.connect();
    let other = rbw_coreutil::hex_str(&node.chain.block(&node.chain.at(1)).raw);
    let tip = hash(&node.chain.tip());
    for (reply, want) in [
        (format!("\"{other}\""), ChainError::WrongHash("getblock")),
        // Nothing but a header.
        (
            format!("\"{}\"", &other[..160]),
            ChainError::WrongHash("getblock"),
        ),
        ("\"00\"".to_owned(), ChainError::WrongHash("getblock")),
        ("\"\"".to_owned(), ChainError::Malformed("getblock")),
        ("\"0\"".to_owned(), ChainError::Malformed("getblock")),
        ("\"00 00\"".to_owned(), ChainError::Malformed("getblock")),
        ("\"zz\"".to_owned(), ChainError::Malformed("getblock")),
        ("{}".to_owned(), ChainError::Malformed("getblock")),
        ("null".to_owned(), ChainError::Malformed("getblock")),
    ] {
        node.fake.on("getblock", Answer::result(reply.clone()));
        assert_eq!(chain.raw_block(&tip, bulk()).unwrap_err(), want);
    }
    assert_eq!(chain.cached_bytes(), 0);
}

/// A block that several ask for at once is read once (`spec/04` CS-008). One that does not come is no block for those who
/// waited for it: the next of them reads it.
#[test]
fn a_block_is_read_once_for_all_who_want_it() {
    let node = Node::with_blocks(2);
    let chain = node.connect();
    let read_by_four = |block| {
        std::thread::scope(|scope| {
            let readers: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| chain.raw_block(&block, bulk()).map(|raw| *raw.hash())))
                .collect();
            let mut read: Vec<_> = readers
                .into_iter()
                .map(|reader| reader.join().unwrap())
                .collect();
            read.sort_by_key(Result::is_ok);
            read
        })
    };
    let slow = || std::thread::sleep(Duration::from_millis(300));
    let tip = hash(&node.chain.tip());
    node.chain.before("getblock", 1, move |_| slow());
    assert_eq!(read_by_four(tip), vec![Ok(tip); 4]);
    assert_eq!(node.asked("getblock"), 1);

    let parent = hash(&node.chain.at(1));
    node.chain
        .lock()
        .refused
        .insert(parent.to_hex(), (-1, "Block not available (pruned data)"));
    node.chain.before("getblock", 1, move |_| slow());
    node.chain
        .before("getblock", 2, |chain| chain.lock().refused.clear());
    assert_eq!(
        read_by_four(parent),
        [
            Err(ChainError::BlockPruned),
            Ok(parent),
            Ok(parent),
            Ok(parent)
        ]
    );
    assert_eq!(node.asked("getblock"), 3);
}

#[test]
fn coins() {
    let node = Node::with_blocks(1);
    let chain = node.connect();
    let output = OutPoint {
        txid: Txid::from_hex(GENESIS_TXID).unwrap(),
        vout: 7,
    };
    node.fake.on(
        "gettxout",
        Answer::result(format!(
            "{{\"bestblock\":\"{GENESIS}\",\"coinbase\":true,\"confirmations\":101,\
             \"scriptPubKey\":{{\"asm\":\"1\",\"hex\":\"51\",\"type\":\"nonstandard\"}},\
             \"value\":0.10000000}}"
        )),
    );
    let coin = chain.coin(&output, true, bulk()).unwrap().unwrap();
    assert_eq!(coin.value, 10_000_000);
    assert_eq!(coin.value_text, "0.10000000", "as the node wrote it");
    assert_eq!(coin.script, [0x51]);
    assert!(coin.coinbase);
    assert_eq!(coin.confirmations, 101);
    assert_eq!(coin.best_block.to_hex(), GENESIS);
    assert_eq!(last_params(&node), format!("[\"{GENESIS_TXID}\",7,true]"));
    chain.coin(&output, false, bulk()).unwrap();
    assert_eq!(last_params(&node), format!("[\"{GENESIS_TXID}\",7,false]"));

    let with = |value: &str, script: &str| {
        format!(
            "{{\"bestblock\":\"{GENESIS}\",\"coinbase\":false,\"confirmations\":0,\
             \"scriptPubKey\":{{\"hex\":\"{script}\"}},\"value\":{value}}}"
        )
    };
    for (value, satoshis) in [
        ("0.00000000", 0),
        ("0.00000001", 1),
        ("20999999.97690000", 2_099_999_997_690_000),
        ("21000000.00000000", 2_100_000_000_000_000),
        // Digits a double would not hold.
        ("12345678.90123457", 1_234_567_890_123_457),
    ] {
        node.fake.on("gettxout", Answer::result(with(value, "")));
        let coin = chain.coin(&output, true, bulk()).unwrap().unwrap();
        assert_eq!((coin.value, coin.value_text.as_str()), (satoshis, value));
        assert!(coin.script.is_empty());
    }
    node.fake.on("gettxout", Answer::result("null"));
    assert_eq!(chain.coin(&output, true, bulk()).unwrap(), None);
    for bad in [
        with("21000000.00000001", "51"),
        with("-0.00000001", "51"),
        with("0.000000001", "51"),
        with("\"1.0\"", "51"),
        with("1.0", "5"),
        with("1.0", "5 1 "),
        "{}".to_owned(),
        "[]".to_owned(),
        "7".to_owned(),
    ] {
        node.fake.on("gettxout", Answer::result(bad.clone()));
        assert_eq!(
            chain.coin(&output, true, bulk()).unwrap_err(),
            ChainError::Malformed("gettxout"),
            "{bad}"
        );
    }
}

/// Many at once are one request.
#[test]
fn coins_in_one_request() {
    let node = Node::with_blocks(1);
    let chain = node.connect();
    let outputs: Vec<_> = (0..3)
        .map(|vout| OutPoint {
            txid: Txid::from_hex(GENESIS_TXID).unwrap(),
            vout,
        })
        .collect();
    node.chain
        .lock()
        .coins
        .insert((GENESIS_TXID.into(), 1), "0.50000000".into());
    let coins = chain.coins(&outputs, false, bulk()).unwrap();
    assert!(coins[0].is_none() && coins[2].is_none());
    assert_eq!(coins[1].as_ref().unwrap().value, 50_000_000);
    assert_eq!(node.taken(), ["batch"]);
    assert_eq!(chain.coins(&[], false, bulk()).unwrap(), []);
    assert!(node.taken().is_empty());
    // One that is an error fails them all.
    node.fake.on("gettxout", Answer::error(-1, "disk on fire"));
    let error = chain.coins(&outputs, true, bulk()).unwrap_err();
    let kept = error.link().unwrap().node_error().unwrap();
    assert_eq!((kept.code(), kept.message()), (-1, &b"disk on fire"[..]));
    node.fake.on("gettxout", Answer::result("7"));
    assert_eq!(
        chain.coins(&outputs, true, bulk()).unwrap_err(),
        ChainError::Malformed("gettxout")
    );
}

/// While a block is being connected the node answers -1 (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1605`):
/// the coins are asked for again until they come, the limit is over or the link is interrupted.
#[test]
fn coins_of_a_chain_that_is_moving() {
    let node = Node::with_blocks(1);
    let chain = node.connect();
    let output = OutPoint {
        txid: Txid::from_hex(GENESIS_TXID).unwrap(),
        vout: 0,
    };
    let moving = |answers: usize, message: &'static str| {
        let left = AtomicUsize::new(answers);
        node.fake.on_call("gettxout", move |_| {
            let taken = left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
            match taken {
                Ok(_) => Answer::error(-1, message),
                Err(_) => Answer::result("null"),
            }
        });
    };
    for message in ["chain view moved", "spend annotations pending"] {
        moving(2, message);
        assert_eq!(chain.coin(&output, true, bulk()).unwrap(), None);
        assert_eq!(node.asked("gettxout"), 3, "{message}");
        node.taken();
        moving(1, message);
        // The first of the batch is refused, and all of it is asked for again.
        assert_eq!(
            chain.coins(&[output, output], false, bulk()).unwrap(),
            [None, None]
        );
        assert_eq!(node.taken(), ["batch", "batch"], "{message}");
    }

    moving(usize::MAX, "chain view moved");
    let hurried = node.connect().with_settle_limit(Duration::from_millis(120));
    let started = Instant::now();
    let error = hurried.coins(&[output], false, bulk()).unwrap_err();
    assert!(started.elapsed() >= Duration::from_millis(120));
    let kept = error.link().unwrap().node_error().unwrap();
    assert_eq!(
        (kept.code(), kept.message()),
        (-1, &b"chain view moved"[..])
    );

    // The code and the whole text, or it is another error.
    for (code, message) in [(-1, "chain view moved."), (-5, "chain view moved")] {
        node.fake.on("gettxout", Answer::error(code, message));
        node.taken();
        chain.coin(&output, true, bulk()).unwrap_err();
        assert_eq!(node.taken().len(), 1, "{code} {message}");
    }

    moving(usize::MAX, "chain view moved");
    let waiting = chain.clone();
    let waiter = thread::spawn(move || waiting.coin(&output, true, bulk()).unwrap_err());
    thread::sleep(Duration::from_millis(60));
    chain.link().interrupt();
    assert_eq!(waiter.join().unwrap(), LinkError::Interrupted.into());
}

/// `rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:572`, `:679`: a transaction of the mempool has no block.
#[test]
fn the_block_of_a_transaction() {
    let node = Node::with_blocks(1);
    let chain = node.connect();
    let txid = Txid::from_hex(GENESIS_TXID).unwrap();
    assert_eq!(chain.transaction_block(&txid, bulk()).unwrap(), None);
    let of = |rest: &str| Answer::result(format!("{{\"txid\":\"{GENESIS_TXID}\"{rest}}}"));
    node.fake.on("getrawtransaction", of(""));
    assert_eq!(chain.transaction_block(&txid, bulk()).unwrap(), None);
    assert_eq!(last_params(&node), format!("[\"{GENESIS_TXID}\",1]"));
    node.fake.on(
        "getrawtransaction",
        of(&format!(",\"blockhash\":\"{GENESIS}\",\"confirmations\":1")),
    );
    assert_eq!(
        chain.transaction_block(&txid, bulk()).unwrap(),
        Some(hash(GENESIS))
    );
    let other = Txid::from_hex(&"cd".repeat(32)).unwrap();
    assert_eq!(
        chain.transaction_block(&other, bulk()).unwrap_err(),
        ChainError::WrongHash("getrawtransaction")
    );
    for bad in [",\"blockhash\":\"\"", ",\"blockhash\":7"] {
        node.fake.on("getrawtransaction", of(bad));
        assert_eq!(
            chain.transaction_block(&txid, bulk()).unwrap_err(),
            ChainError::Malformed("getrawtransaction"),
            "{bad}"
        );
    }
}

#[test]
fn raw_transactions() {
    let node = Node::with_blocks(1);
    let chain = node.connect();
    let txid = Txid::from_hex(GENESIS_TXID).unwrap();
    assert_eq!(chain.raw_transaction(&txid, bulk()).unwrap(), None);
    node.chain
        .lock()
        .transactions
        .insert(GENESIS_TXID.into(), GENESIS_COINBASE.into());
    let tx = chain.raw_transaction(&txid, bulk()).unwrap().unwrap();
    assert_eq!(tx.txid(), &txid);
    assert_eq!(tx.bytes(), try_parse_hex(GENESIS_COINBASE).unwrap());
    assert_eq!(last_params(&node), format!("[\"{GENESIS_TXID}\",0]"));

    // Another transaction than the one asked for.
    let other = Txid::from_hex(&"cd".repeat(32)).unwrap();
    node.chain
        .lock()
        .transactions
        .insert(other.to_hex(), GENESIS_COINBASE.into());
    assert_eq!(
        chain.raw_transaction(&other, bulk()).unwrap_err(),
        ChainError::WrongHash("getrawtransaction")
    );
    for bad in [
        "\"\"",
        "\"00\"",
        "{}",
        "null",
        &format!("\"{GENESIS_COINBASE}00\""),
    ] {
        node.fake.on("getrawtransaction", Answer::result(bad));
        assert_eq!(
            chain.raw_transaction(&txid, bulk()).unwrap_err(),
            ChainError::Malformed("getrawtransaction")
        );
    }
}

#[test]
fn waiting_for_a_height() {
    let node = Node::with_blocks(3);
    let chain = node.connect();
    // Reached already: at once.
    let tip = chain.wait_for_height(2, Duration::from_secs(60)).unwrap();
    assert_eq!((tip.hash.to_hex(), tip.height), (node.chain.tip(), 3));
    // The node's 0 means "do not wait" and Core's "without limit": never sent.
    let tip = chain.wait_for_height(4, Duration::ZERO).unwrap();
    assert_eq!(tip.height, 3);
    assert_eq!(last_params(&node), "[4,1]");
    // Longer than the node grants; here it answers at once.
    chain.wait_for_height(0, Duration::from_secs(3600)).unwrap();
    assert_eq!(last_params(&node), "[0,120000]");
    chain
        .wait_for_height(u32::MAX, Duration::from_millis(1))
        .unwrap();
    assert_eq!(last_params(&node), "[2147483647,1]");
    // A block during the wait.
    let for_thread = node.chain.clone();
    let miner = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        for_thread.mine(1);
    });
    let tip = chain.wait_for_height(4, Duration::from_secs(60)).unwrap();
    assert_eq!((tip.hash.to_hex(), tip.height), (node.chain.tip(), 4));
    miner.join().unwrap();
    for bad in ["null", "{}", "{\"hash\":\"00\",\"height\":1}", "[]"] {
        node.fake.on("waitforblockheight", Answer::result(bad));
        assert_eq!(
            chain
                .wait_for_height(1, Duration::from_millis(1))
                .unwrap_err(),
            ChainError::Malformed("waitforblockheight")
        );
    }
}

/// The link's errors come through as they are.
#[test]
fn the_links_errors() {
    let node = Node::with_blocks(1);
    let chain = node.connect();
    node.fake.inject(Fault::WorkQueueFull, u32::MAX);
    let soon = std::time::Instant::now() + Duration::from_millis(50);
    assert_eq!(
        chain.best_hash(Urgency::barrier(soon)).unwrap_err(),
        ChainError::Link(LinkError::Overloaded)
    );
    node.fake.clear_faults();
    node.go_away();
    let error = chain.best_hash(bulk()).unwrap_err();
    assert_eq!(error, ChainError::Link(LinkError::NotServing));
    assert!(error.is_not_serving());
    node.come_back();
    assert!(chain.best_hash(bulk()).is_ok());
    node.fake
        .on("getbestblockhash", Answer::error(-28, "Loading"));
    assert!(chain.best_hash(bulk()).unwrap_err().is_not_serving());
    for bad in ["\"\"", "null", "\"00\"", "7"] {
        node.fake.on("getbestblockhash", Answer::result(bad));
        assert_eq!(
            chain.best_hash(bulk()).unwrap_err(),
            ChainError::Malformed("getbestblockhash")
        );
    }
}
