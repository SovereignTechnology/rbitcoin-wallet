//! No raw transaction, script, address, outpoint or asked-for hash is in any error text or `Debug` output
//! (`spec/06` SE-001, SE-015; `spec/04` CS-007).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fmt::Debug;

use rbw_chain::{Chain, ChainError, ChainEvent, Follower, OutPoint, RECENT, Txid};
use rbw_testkit::{Answer, Fault};

use common::{GENESIS, GENESIS_COINBASE, Node, bulk, hash};

/// The asked-for txid, and what every reply of these tests holds.
const CANARY: &str = "c0ffee11c0ffee22c0ffee33c0ffee44c0ffee55c0ffee66c0ffee77c0ffee88";

#[track_caller]
fn assert_clean(what: &str, text: &str) {
    for shown in [CANARY, &CANARY[..12], "c0ffee", "88eeffc0"] {
        assert!(!text.contains(shown), "{what}: {text}");
    }
    // As a `Debug` of the bytes shows them, in either order, in decimal or hex digits.
    for shown in ["192, 255, 238", "238, 255, 192"] {
        assert!(!text.contains(shown), "{what}: {text}");
    }
    // Hashes and transactions of the fake's chain.
    for shown in [&GENESIS[..16], &GENESIS_COINBASE[84..120], "06226e46"] {
        assert!(!text.contains(shown), "{what}: {text}");
    }
}

#[track_caller]
fn clean(what: &str, value: &impl Debug) {
    assert_clean(what, &format!("{value:?}"));
    assert_clean(what, &format!("{value:#?}"));
}

/// Every query with the canary as what is asked for.
fn failures(chain: &Chain) -> Vec<(&'static str, ChainError)> {
    let asked = hash(CANARY);
    let txid = Txid::from_hex(CANARY).unwrap();
    let output = OutPoint {
        txid,
        vout: 4_070_091_921,
    };
    let mut failed = Vec::new();
    let mut note =
        |what, error: Option<ChainError>| failed.extend(error.map(|error| (what, error)));
    note("best", chain.best_hash(bulk()).err());
    note("info", chain.info(bulk()).err());
    note("header", chain.header(&asked, bulk()).err());
    note("hash_at", chain.hash_at(4_070_091, bulk()).err());
    note("raw_block", chain.raw_block(&asked, bulk()).err());
    note("coin", chain.coin(&output, true, bulk()).err());
    note(
        "raw_transaction",
        chain.raw_transaction(&txid, bulk()).err(),
    );
    note(
        "hashes_at",
        chain.hashes_at(4_070_091..4_070_093, bulk()).err(),
    );
    match chain.headers(&[asked], bulk()) {
        Ok(entries) => {
            for entry in entries {
                note("headers entry", entry.err());
            }
        }
        Err(error) => note("headers", Some(error)),
    }
    failed
}

#[test]
fn errors_show_nothing() {
    let node = Node::with_blocks(2);
    let mut seen = 0;
    for answer in [
        Answer::error(-5, &format!("No such transaction {CANARY}")),
        Answer::error(-8, CANARY),
        Answer::error(-1, &format!("script {CANARY} at address {CANARY}")),
        Answer::result(format!("\"{CANARY}\"")),
        Answer::result(format!("\"{CANARY}00\"")),
        Answer::result(format!("\"{GENESIS_COINBASE}{CANARY}\"")),
        Answer::result(format!(
            "{{\"hash\":\"{CANARY}\",\"hex\":\"{CANARY}\",\"value\":\"{CANARY}\"}}"
        )),
        Answer::result(format!("[\"{CANARY}\"]")),
        Answer::Fault(Fault::Status(500, CANARY.as_bytes().to_vec())),
        Answer::Body(CANARY.as_bytes().to_vec()),
        Answer::Fault(Fault::CloseMidReply),
    ] {
        let chain = node.connect();
        node.fake.on("getbestblockhash", answer.clone());
        for method in [
            "getblockchaininfo",
            "getblockheader",
            "getblockhash",
            "getblock",
            "gettxout",
            "getrawtransaction",
        ] {
            node.fake.on(method, answer.clone());
        }
        for (what, error) in failures(&chain) {
            seen += 1;
            assert_clean(what, &error.to_string());
            clean(what, &error);
            let texts = error.to_string() + &format!("{error:?}");
            assert!(
                !texts.contains("4070091") && !texts.contains("4_070_091"),
                "{texts}"
            );
        }
    }
    assert!(
        seen > 60,
        "{seen}: the list reaches the failures it is meant to reach"
    );
}

#[test]
fn values_show_nothing() {
    let node = Node::with_blocks(2);
    let chain = node.connect();
    let txid = Txid::from_hex(CANARY).unwrap();
    clean("txid", &txid);
    clean("outpoint", &OutPoint { txid, vout: 1 });
    clean("hash", &hash(CANARY));
    clean("chain", &chain);

    node.fake.on(
        "gettxout",
        Answer::result(format!(
            "{{\"bestblock\":\"{CANARY}\",\"coinbase\":false,\"confirmations\":1,\
             \"scriptPubKey\":{{\"address\":\"{CANARY}\",\"hex\":\"{CANARY}\"}},\
             \"value\":1.00000000}}"
        )),
    );
    let coin = chain
        .coin(&OutPoint { txid, vout: 1 }, true, bulk())
        .unwrap()
        .unwrap();
    clean("coin", &coin);
    // `Debug` of an amount would be a wallet's too.
    assert!(!format!("{coin:?}").contains("100000000"));

    let genesis =
        Txid::from_hex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
    node.chain
        .lock()
        .transactions
        .insert(genesis.unwrap().to_hex(), GENESIS_COINBASE.into());
    let transaction = chain
        .raw_transaction(&genesis.unwrap(), bulk())
        .unwrap()
        .unwrap();
    clean("transaction", &transaction);
    let block = chain.raw_block(&hash(GENESIS), bulk()).unwrap();
    clean("block", &block);
    let header = chain.header(&hash(GENESIS), bulk()).unwrap();
    clean("header", &header);
    clean("headers", &chain.headers(&[hash(GENESIS)], bulk()));

    let mut follower = Follower::new(chain, RECENT);
    let change = follower.sync(bulk()).unwrap();
    clean("change", &change);
    clean("follower", &follower);
    clean("move", &ChainEvent::Moved(hash(CANARY)));
    clean(
        "event",
        &ChainEvent::Tip {
            hash: hash(GENESIS),
            height: 0,
            initial_download: false,
        },
    );
}
