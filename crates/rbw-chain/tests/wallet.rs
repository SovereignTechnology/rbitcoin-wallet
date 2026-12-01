//! The queries of wallet processes against a fake node.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use rbw_chain::{BlockHash, ChainError, OutPoint, RawTransaction, Txid};
use rbw_chainlink::{Broadcast, FeeEstimate, Policy};
use rbw_coreutil::try_parse_hex;
use rbw_nodelink::LinkError;
use rbw_testkit::{Answer, Fault};

use common::{GENESIS_COINBASE, Node, bulk};

const GENESIS_TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

/// The parameters of the last request.
fn last_params(node: &Node) -> String {
    let request = node.fake.requests().pop().unwrap();
    String::from_utf8(request.params.unwrap()).unwrap()
}

fn id(n: u8) -> Txid {
    Txid::from_bytes([n; 32])
}

fn quoted(n: u8) -> String {
    format!("\"{}\"", id(n).to_hex())
}

fn genesis_transaction() -> RawTransaction {
    let txid = Txid::from_hex(GENESIS_TXID).unwrap();
    RawTransaction::checked(try_parse_hex(GENESIS_COINBASE).unwrap(), &txid).unwrap()
}

#[track_caller]
fn assert_malformed<T: std::fmt::Debug>(result: Result<T, ChainError>, method: &'static str) {
    assert_eq!(result.map(|_| ()), Err(ChainError::Malformed(method)));
}

#[test]
fn the_mempool() {
    let node = Node::with_blocks(0);
    let chain = node.connect();
    node.fake.on(
        "getrawmempool",
        Answer::result(format!(
            "{{\"mempool_sequence\":18446744073709551615,\"txids\":[{},{}]}}",
            quoted(1),
            quoted(2)
        )),
    );
    let mempool = chain.mempool(bulk()).unwrap().unwrap();
    assert_eq!(mempool.sequence, u64::MAX);
    assert_eq!(mempool.txids, [id(1), id(2)]);
    assert_eq!(last_params(&node), "[false,true]");
    // `Debug` shows how many there are.
    assert!(!format!("{mempool:?}").contains("01"));

    node.fake.on(
        "getrawmempool",
        Answer::error(-10, "Bitcoin is downloading blocks..."),
    );
    assert_eq!(chain.mempool(bulk()).unwrap(), None);
    node.fake
        .on("getrawmempool", Answer::error(-1, "something else"));
    assert!(chain.mempool(bulk()).is_err());
    for bad in [
        "[]",
        "{\"txids\":[]}",
        "{\"mempool_sequence\":1}",
        "{\"mempool_sequence\":1,\"txids\":[\"00\"]}",
        "{\"mempool_sequence\":-1,\"txids\":[]}",
        "{\"mempool_sequence\":1,\"txids\":{}}",
    ] {
        node.fake.on("getrawmempool", Answer::result(bad));
        assert_malformed(chain.mempool(bulk()), "getrawmempool");
    }
}

/// `getmempoolentry` as the node writes it (`rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:148-218`).
fn entry_json() -> String {
    format!(
        "{{\"ancestorcount\":2,\"ancestorfees\":300,\"ancestorsize\":250,\"bip125-replaceable\":true,\
         \"chunkweight\":440,\"depends\":[{}],\"descendantcount\":3,\"descendantfees\":400,\
         \"descendantsize\":360,\"fee\":0.00000200,\"fees\":{{\"ancestor\":0.00000300,\"base\":0.00000200,\
         \"chunk\":0.00000200,\"descendant\":0.00000400,\"modified\":-0.00000050}},\"height\":0,\
         \"modifiedfee\":0.00000200,\"spentby\":[{},{}],\"time\":1700000000,\"unbroadcast\":false,\
         \"vsize\":110,\"vsize_adjusted\":110,\"vsize_bip141\":110,\"weight\":440,\"wtxid\":{}}}",
        quoted(1),
        quoted(2),
        quoted(3),
        quoted(4)
    )
}

#[test]
fn mempool_entries() {
    let node = Node::with_blocks(0);
    let chain = node.connect();
    node.fake
        .on("getmempoolentry", Answer::result(entry_json()));
    let entries = chain.mempool_entries(&[id(9)], bulk()).unwrap();
    let entry = entries[0].clone().unwrap();
    assert_eq!((entry.size, entry.fee, entry.modified_fee), (110, 200, -50));
    assert_eq!(
        (
            entry.ancestor_count,
            entry.ancestor_size,
            entry.ancestor_fees
        ),
        (2, 250, 300)
    );
    assert_eq!(
        (
            entry.descendant_count,
            entry.descendant_size,
            entry.descendant_fees
        ),
        (3, 360, 400)
    );
    assert_eq!((entry.time, entry.replaceable), (1_700_000_000, true));
    assert_eq!(entry.depends, [id(1)]);
    assert_eq!(entry.spent_by, [id(2), id(3)]);
    assert!(!format!("{entry:?}").contains("110"));
    // Not there: each in its place, and one request for all.
    node.taken();
    node.fake.on(
        "getmempoolentry",
        Answer::error(-5, "Transaction not in mempool"),
    );
    assert_eq!(
        chain.mempool_entries(&[id(8), id(9)], bulk()).unwrap(),
        [None, None]
    );
    assert_eq!(node.taken(), ["batch"]);
    assert_eq!(chain.mempool_entries(&[], bulk()).unwrap(), []);
    assert_eq!(node.taken(), [""; 0]);
    node.fake.on(
        "getmempoolentry",
        Answer::error(-1, "mempool not available"),
    );
    assert!(chain.mempool_entries(&[id(8)], bulk()).is_err());
    for member in [
        "\"vsize\":110,",
        "\"time\":1700000000,",
        "\"ancestorcount\":2,",
        "\"bip125-replaceable\":true,",
        "\"base\":0.00000200,",
    ] {
        let json = entry_json();
        assert!(json.contains(member), "{member}");
        node.fake
            .on("getmempoolentry", Answer::result(json.replace(member, "")));
        assert_malformed(chain.mempool_entries(&[id(9)], bulk()), "getmempoolentry");
    }
    let text = entry_json().replace("\"base\":0.00000200", "\"base\":\"0.00000200\"");
    node.fake.on("getmempoolentry", Answer::result(text));
    assert_malformed(chain.mempool_entries(&[id(9)], bulk()), "getmempoolentry");
}

#[test]
fn a_cluster() {
    let node = Node::with_blocks(0);
    let chain = node.connect();
    node.fake.on(
        "getmempoolcluster",
        Answer::result(format!(
            "{{\"chunks\":[{{\"chunkfee\":0.1,\"chunkweight\":4,\"txs\":[{}]}},{{\"chunkfee\":0.1,\
             \"chunkweight\":4,\"txs\":[{},{}]}}],\"clusterweight\":8,\"txcount\":3}}",
            quoted(1),
            quoted(2),
            quoted(3)
        )),
    );
    assert_eq!(
        chain.mempool_cluster(&id(2), bulk()).unwrap().unwrap(),
        [id(1), id(2), id(3)]
    );
    assert_eq!(last_params(&node), format!("[{}]", quoted(2)));
    node.fake.on(
        "getmempoolcluster",
        Answer::error(-5, "Transaction not in mempool"),
    );
    assert_eq!(chain.mempool_cluster(&id(2), bulk()).unwrap(), None);
    for bad in ["{}", "{\"chunks\":[{}]}", "{\"chunks\":[{\"txs\":[1]}]}"] {
        node.fake.on("getmempoolcluster", Answer::result(bad));
        assert_malformed(chain.mempool_cluster(&id(2), bulk()), "getmempoolcluster");
    }
}

#[test]
fn spenders() {
    let node = Node::with_blocks(0);
    let chain = node.connect();
    let outputs = [
        OutPoint {
            txid: id(1),
            vout: 0,
        },
        OutPoint {
            txid: id(1),
            vout: 7,
        },
    ];
    let row = |n: u8, vout: u32, spender: &str| {
        format!("{{{spender}\"txid\":{},\"vout\":{vout}}}", quoted(n))
    };
    let spender = format!("\"spendingtxid\":{},", quoted(9));
    let answer = |rows: &[String]| Answer::result(format!("[{}]", rows.join(",")));
    node.fake.on(
        "gettxspendingprevout",
        answer(&[row(1, 0, &spender), row(1, 7, "")]),
    );
    assert_eq!(
        chain.spenders(&outputs, bulk()).unwrap(),
        [Some(id(9)), None]
    );
    assert_eq!(
        last_params(&node),
        format!(
            "[[{{\"txid\":{},\"vout\":0}},{{\"txid\":{},\"vout\":7}}]]",
            quoted(1),
            quoted(1)
        )
    );
    node.taken();
    assert_eq!(chain.spenders(&[], bulk()).unwrap(), []);
    assert_eq!(node.taken(), [""; 0]);
    // Of other outputs, in another order, too few.
    for rows in [
        &[row(1, 0, ""), row(2, 7, "")][..],
        &[row(1, 7, ""), row(1, 0, "")],
        &[row(1, 0, "")],
    ] {
        node.fake.on("gettxspendingprevout", answer(rows));
        assert_malformed(chain.spenders(&outputs, bulk()), "gettxspendingprevout");
    }
}

#[test]
fn policy_and_estimates() {
    let node = Node::with_blocks(0);
    let chain = node.connect();
    node.fake.on(
        "getmempoolinfo",
        Answer::result(
            "{\"bytes\":0,\"fullrbf\":true,\"incrementalrelayfee\":0.00000100,\"limitclustercount\":64,\
             \"limitclustersize\":101000,\"loaded\":true,\"mempoolminfee\":0.00001000,\
             \"minrelaytxfee\":0.00000100}",
        ),
    );
    assert_eq!(
        chain.policy(bulk()).unwrap(),
        Policy {
            mempool_min_fee: 1000,
            min_relay_fee: 100,
            incremental_relay_fee: 100,
            cluster_count: 64,
            cluster_size: 101_000,
        }
    );
    node.fake.on("getmempoolinfo", Answer::result("{}"));
    assert_malformed(chain.policy(bulk()), "getmempoolinfo");

    node.fake.on(
        "estimatesmartfee",
        Answer::result("{\"blocks\":2,\"feerate\":0.00012345}"),
    );
    assert_eq!(
        chain.fee_estimate(1, true, bulk()).unwrap(),
        FeeEstimate {
            rate: Some(12_345),
            blocks: 2
        }
    );
    assert_eq!(last_params(&node), "[1,\"conservative\"]");
    node.fake.on(
        "estimatesmartfee",
        Answer::result("{\"blocks\":6,\"errors\":[\"Insufficient data or no feerate found\"]}"),
    );
    assert_eq!(
        chain.fee_estimate(6, false, bulk()).unwrap(),
        FeeEstimate {
            rate: None,
            blocks: 6
        }
    );
    assert_eq!(last_params(&node), "[6,\"economical\"]");
    node.fake.on(
        "estimatesmartfee",
        Answer::result("{\"blocks\":6,\"feerate\":\"x\"}"),
    );
    assert_malformed(chain.fee_estimate(6, false, bulk()), "estimatesmartfee");
}

#[test]
fn many_transactions() {
    let node = Node::with_blocks(0);
    let chain = node.connect();
    let transaction = genesis_transaction();
    node.chain
        .lock()
        .transactions
        .insert(GENESIS_TXID.into(), GENESIS_COINBASE.into());
    let got = chain
        .raw_transactions(&[*transaction.txid(), id(3)], bulk())
        .unwrap();
    assert_eq!(got, [Some(transaction), None]);
    assert_eq!(node.taken(), ["batch"]);
    // Another one than was asked for.
    node.chain
        .lock()
        .transactions
        .insert(id(3).to_hex(), GENESIS_COINBASE.into());
    assert_eq!(
        chain.raw_transactions(&[id(3)], bulk()),
        Err(ChainError::WrongHash("getrawtransaction"))
    );
}

#[test]
fn sending() {
    let node = Node::with_blocks(0);
    let chain = node.connect();
    let transaction = genesis_transaction();
    node.fake.on(
        "sendrawtransaction",
        Answer::result(format!("\"{GENESIS_TXID}\"")),
    );
    assert_eq!(
        chain.broadcast(&transaction, true, bulk()).unwrap(),
        Broadcast::Accepted
    );
    assert_eq!(
        last_params(&node),
        format!("[\"{GENESIS_COINBASE}\",0,21000000]")
    );
    chain.broadcast(&transaction, false, bulk()).unwrap();
    assert_eq!(
        last_params(&node),
        format!("[\"{GENESIS_COINBASE}\",null,21000000]")
    );
    for (code, said, heard) in [
        (
            -26,
            "min relay fee not met, 1 < 2",
            "min relay fee not met, 1 < 2",
        ),
        (
            -25,
            "bad-txns-inputs-missingorspent",
            "bad-txns-inputs-missingorspent",
        ),
        (-27, "a\u{e9}", "a??"),
    ] {
        node.fake
            .on("sendrawtransaction", Answer::error(code, said));
        assert_eq!(
            chain.broadcast(&transaction, true, bulk()).unwrap(),
            Broadcast::Refused {
                code: i32::try_from(code).unwrap(),
                reason: heard.into()
            }
        );
    }
    // The node took something else, it says.
    node.fake
        .on("sendrawtransaction", Answer::result(quoted(1)));
    assert_eq!(
        chain.broadcast(&transaction, true, bulk()),
        Err(ChainError::WrongHash("sendrawtransaction"))
    );
}

/// What was sent once is not sent again, whatever became of it.
#[test]
fn nothing_is_sent_twice() {
    let node = Node::with_blocks(0);
    let chain = node.connect();
    node.fake
        .on("sendrawtransaction", Answer::Fault(Fault::CloseBeforeReply));
    let error = chain
        .broadcast(&genesis_transaction(), true, bulk())
        .unwrap_err();
    assert_eq!(error.link(), Some(&LinkError::Lost));
    assert_eq!(node.asked("sendrawtransaction"), 1);
}

/// `getindexinfo` and `getblockfilter`.
#[test]
fn filters() {
    let node = Node::with_blocks(4);
    let chain = node.connect();
    let index = "{\"basic block filter index\":{\"synced\":false,\"best_block_height\":0}}";
    for (answer, expected) in [(index, true), ("{}", false)] {
        node.fake.on("getindexinfo", Answer::result(answer));
        assert_eq!(chain.has_filters(bulk()), Ok(expected));
        assert_eq!(last_params(&node), "[\"basic block filter index\"]");
    }
    node.fake.on("getindexinfo", Answer::result("[]"));
    assert_malformed(chain.has_filters(bulk()), "getindexinfo");

    let at = |height: u32| chain.hash_at(height, bulk()).unwrap().unwrap();
    let blocks: Vec<BlockHash> = (0..=4).map(at).collect();
    let asked = |first: &BlockHash, count: u32| -> Vec<(BlockHash, bool)> {
        chain
            .filters(first, count, bulk())
            .unwrap()
            .into_iter()
            .map(|row| (row.block, row.filter.is_some()))
            .collect()
    };
    let rows = |heights: std::ops::RangeInclusive<usize>, there: bool| -> Vec<(BlockHash, bool)> {
        blocks[heights]
            .iter()
            .map(|block| (*block, there))
            .collect()
    };
    node.fake.on(
        "getblockfilter",
        Answer::result("{\"filter\":\"00\",\"header\":\"00\"}"),
    );
    assert_eq!(asked(&blocks[1], 2), rows(1..=2, true));
    assert_eq!(asked(&blocks[1], 50), rows(1..=4, true));
    assert_eq!(asked(&blocks[4], 50), rows(4..=4, true));
    assert_eq!(asked(&blocks[0], 1), rows(0..=0, true));
    assert_eq!(asked(&BlockHash::from_bytes([9; 32]), 5), []);
    // The node has none of the block, or not yet, or no index.
    for (code, text) in [
        (
            -5,
            "Filter not found. Block was not connected to active chain.",
        ),
        (-1, "Index is not enabled for filtertype basic"),
    ] {
        node.fake.on("getblockfilter", Answer::error(code, text));
        assert_eq!(asked(&blocks[2], 2), rows(2..=3, false));
    }
    node.fake
        .on("getblockfilter", Answer::error(-32601, "Method not found"));
    assert!(chain.filters(&blocks[2], 1, bulk()).is_err());
    for bad in ["{}", "null", "{\"filter\":\"\"}", "{\"filter\":\"01\"}"] {
        node.fake.on("getblockfilter", Answer::result(bad));
        assert_malformed(chain.filters(&blocks[2], 1, bulk()), "getblockfilter");
    }
}
