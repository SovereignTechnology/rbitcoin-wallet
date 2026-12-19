//! `gettxoutproof` and `verifytxoutproof` over a chain in a list: what `core:test/functional/rpc_txoutproof.py` does,
//! and what it leaves out.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::{List, block_with_root, transaction};
use rbw_chainlink::{
    BlockFilter, BlockHash, ChainSource, Coin, Header, Mempool, OutPoint, QueryError, RawBlock,
    RawTransaction, Txid,
};
use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_json::Value;
use rbw_keys::params::REGTEST;
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_util::Util;
use rbw_worker::{Call, Handler};

/// The list, and the test that still looks at it.
#[derive(Clone)]
struct Shared(Arc<List>);

impl ChainSource for Shared {
    fn best_hash(&self) -> Result<BlockHash, QueryError> {
        self.0.best_hash()
    }
    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, QueryError> {
        self.0.hash_at(height)
    }
    fn header(&self, hash: &BlockHash) -> Result<Option<Header>, QueryError> {
        self.0.header(hash)
    }
    fn raw_block(&self, hash: &BlockHash) -> Result<RawBlock, QueryError> {
        self.0.raw_block(hash)
    }
    fn coins(
        &self,
        outputs: &[OutPoint],
        include_mempool: bool,
    ) -> Result<Vec<Option<Coin>>, QueryError> {
        self.0.coins(outputs, include_mempool)
    }
    fn raw_transaction(&self, txid: &Txid) -> Result<Option<RawTransaction>, QueryError> {
        self.0.raw_transaction(txid)
    }
    fn transaction_block(&self, txid: &Txid) -> Result<Option<BlockHash>, QueryError> {
        self.0.transaction_block(txid)
    }
    fn mempool(&self) -> Result<Option<Mempool>, QueryError> {
        self.0.mempool()
    }
    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError> {
        self.0.transactions(txids)
    }
    fn has_filters(&self) -> Result<bool, QueryError> {
        self.0.has_filters()
    }
    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError> {
        self.0.filters(first, count)
    }
}

struct Node {
    util: Util<Shared>,
    list: Arc<List>,
}

impl Node {
    fn new(list: &Arc<List>, tx_index: bool) -> Self {
        Self {
            util: Util::new(&REGTEST, Shared(Arc::clone(list)), tx_index),
            list: Arc::clone(list),
        }
    }

    fn call(&self, method: &str, params: &str) -> Result<String, RpcError> {
        let call = Call {
            method: method.into(),
            user: Vec::new(),
            peer: None,
            wallet: None,
            file: None,
            params: params.into(),
        };
        self.util
            .call(&call)
            .map(|json| String::from_utf8(json).unwrap())
    }

    /// The proof, without its quotes.
    fn proof(&self, txids: &[&Txid], block: Option<&BlockHash>) -> Result<String, RpcError> {
        let list = txid_list(txids);
        let params = match block {
            Some(hash) => format!("[{list},\"{}\"]", hash.to_hex()),
            None => format!("[{list}]"),
        };
        self.call("gettxoutproof", &params)
            .map(|json| json.trim_matches('"').to_owned())
    }

    fn verify(&self, proof: &str) -> Result<String, RpcError> {
        self.call("verifytxoutproof", &format!("[\"{proof}\"]"))
    }

    /// That the proof proves these, in this order.
    #[track_caller]
    fn proves(&self, proof: Result<String, RpcError>, txids: &[&Txid]) {
        assert_eq!(self.verify(&proof.unwrap()), Ok(txid_list(txids)));
    }
}

fn txid_list(txids: &[&Txid]) -> String {
    let quoted: Vec<_> = txids
        .iter()
        .map(|t| format!("\"{}\"", t.to_hex()))
        .collect();
    format!("[{}]", quoted.join(","))
}

fn error<T>(code: RpcErrorCode, message: &str) -> Result<T, RpcError> {
    Err(RpcError::new(code, message))
}

fn not_yet<T>() -> Result<T, RpcError> {
    error(
        RpcErrorCode::InvalidAddressOrKey,
        "Transaction not yet in block",
    )
}

/// `core:test/functional/rpc_txoutproof.py:26-105`.
#[test]
fn core_rpc_txoutproof() {
    let coinbase1 = transaction(100, 2);
    let (tx1, tx2, tx3) = (transaction(1, 1), transaction(2, 1), transaction(3, 1));
    let (txid1, txid2, txid3) = (*tx1.txid(), *tx2.txid(), *tx3.txid());
    let mut list = List::default();
    list.transactions.insert(txid1, tx1.clone());
    let empty = Arc::new(list);
    // In the mempool alone.
    assert_eq!(Node::new(&empty, false).proof(&[&txid1], None), not_yet());
    assert_eq!(Node::new(&empty, true).proof(&[&txid1], None), not_yet());

    let mut list = List::default();
    let block1 = list.connect(1, &[coinbase1.clone(), tx1.clone(), tx2.clone()]);
    let one = Arc::new(list);
    let node = Node::new(&one, false);
    node.proves(node.proof(&[&txid1], None), &[&txid1]);
    // In the order of the block, whatever the order of the question.
    node.proves(node.proof(&[&txid1, &txid2], None), &[&txid1, &txid2]);
    node.proves(node.proof(&[&txid2, &txid1], None), &[&txid1, &txid2]);
    node.proves(
        node.proof(&[&txid1, &txid2], Some(&block1)),
        &[&txid1, &txid2],
    );

    let mut list = List::default();
    list.connect(1, &[coinbase1, tx1, tx2.clone()]);
    list.connect(2, &[transaction(200, 1), tx3]);
    list.spend(&txid2);
    let only_header = block_with_root(9, &[tx2], [7; 32]);
    let only_header_hash = *only_header.hash();
    list.blocks.insert(only_header_hash, only_header);
    list.headers_only.insert(only_header_hash);
    let two = Arc::new(list);
    let (plain, indexed) = (Node::new(&two, false), Node::new(&two, true));
    let good = format!("\"{}\"", txid2.to_hex());
    for (params, message) in [
        (
            "[[\"00000000000000000000000000000000\"]]".to_owned(),
            "txid must be of length 64 (not 32, for '00000000000000000000000000000000')",
        ),
        (
            format!("[[\"ZZZ{}\"]]", "0".repeat(61)),
            "txid must be hexadecimal string (not 'ZZZ0000000000000000000000000000000000000000000000000000000000000')",
        ),
        (
            format!("[[{good}],\"00000000000000000000000000000000\"]"),
            "blockhash must be of length 64 (not 32, for '00000000000000000000000000000000')",
        ),
        (
            format!("[[{good}],\"ZZZ{}\"]", "0".repeat(61)),
            "blockhash must be hexadecimal string (not 'ZZZ0000000000000000000000000000000000000000000000000000000000000')",
        ),
        ("[[]]".to_owned(), "Parameter 'txids' cannot be empty"),
        (
            "[[],\"00\"]".to_owned(),
            "Parameter 'txids' cannot be empty",
        ),
        (
            format!("[[{good},{good}]]"),
            &format!("Invalid parameter, duplicated txid: {}", txid2.to_hex()),
        ),
    ] {
        assert_eq!(
            plain.call("gettxoutproof", &params),
            error(RpcErrorCode::InvalidParameter, message),
            "{params}"
        );
    }
    assert!(two.take_asked().is_empty(), "nothing of it was asked");

    // Its one output is spent, so it is found with the block or the index alone.
    assert_eq!(plain.proof(&[&txid2], None), not_yet());
    plain.proves(plain.proof(&[&txid2], Some(&block1)), &[&txid2]);
    assert_eq!(
        plain.proof(&[&txid2], Some(&BlockHash::from_bytes([0; 32]))),
        error(RpcErrorCode::InvalidAddressOrKey, "Block not found")
    );
    assert_eq!(
        plain.proof(&[&txid2], Some(&only_header_hash)),
        error(
            RpcErrorCode::MiscError,
            "Block not available (not fully downloaded)"
        )
    );
    plain.proves(plain.proof(&[&txid1], None), &[&txid1]);
    // One of them is unspent.
    plain.proves(plain.proof(&[&txid1, &txid2], None), &[&txid1, &txid2]);
    plain.proves(plain.proof(&[&txid2, &txid1], None), &[&txid1, &txid2]);
    plain.proves(indexed.proof(&[&txid2], None), &[&txid2]);
    assert_eq!(
        plain.proof(&[&txid1, &txid3], None),
        error(
            RpcErrorCode::InvalidAddressOrKey,
            "Not all transactions found in specified or retrieved block"
        )
    );

    // A proof that is tweaked: up the tree, to a block of one transaction that is the root.
    let proof = indexed.proof(&[&txid1, &txid2], None).unwrap();
    assert_eq!(plain.verify(&proof), Ok(txid_list(&[&txid1, &txid2])));
    let header = &proof[..160];
    let root = &proof[72..136];
    let tweaked = format!("{header}0100000001{root}0101");
    for node in [&plain, &indexed] {
        assert_eq!(node.verify(&tweaked), Ok("[]".to_owned()));
    }
}

/// What Core finds and what it does not: the questions behind the answers.
#[test]
fn the_index_is_asked_about_the_first_alone() {
    let (a, b) = (transaction(1, 1), transaction(2, 3));
    let mut txids = [*a.txid(), *b.txid()];
    let mut list = List::default();
    list.connect(1, &[transaction(100, 1), a]);
    list.connect(2, &[transaction(200, 1), b]);
    for txid in &txids {
        list.spend(txid);
    }
    // `std::set` orders them by their bytes.
    txids.sort();
    let [first, second] = txids;
    // The index does not know the first: the second is not looked up.
    list.blocks_of.remove(&first);
    let list = Arc::new(list);
    let node = Node::new(&list, true);
    assert_eq!(node.proof(&[&second, &first], None), not_yet());
    assert_eq!(
        node.list.take_asked(),
        [
            "raw_transaction",
            "coins",
            "raw_transaction",
            "coins",
            "transaction_block"
        ]
    );
    node.proves(node.proof(&[&second], None), &[&second]);
    let plain = Node::new(&list, false);
    list.take_asked();
    assert_eq!(plain.proof(&[&second], None), not_yet());
    assert_eq!(list.take_asked(), ["raw_transaction", "coins"]);
}

/// A transaction with more outputs than one question holds, of which the last is unspent.
#[test]
fn every_output_is_looked_at() {
    let mut raw = transaction(1, 0).bytes().to_vec();
    let lock_time = raw.split_off(raw.len() - 4);
    raw.pop();
    raw.extend_from_slice(&[0xfd, 0xd1, 0x07]);
    for _ in 0..2001 {
        raw.extend_from_slice(&[0; 9]);
    }
    raw.extend_from_slice(&lock_time);
    let txid = Txid::from_bytes(rbw_chainlink::sha256d(&[&raw]));
    let many = RawTransaction::checked(raw, &txid).unwrap();
    let mut list = List::default();
    list.connect(1, &[transaction(100, 1), many]);
    list.unspent
        .retain(|(of, vout)| *of != txid || *vout == 2000);
    let list = Arc::new(list);
    let node = Node::new(&list, false);
    node.proves(node.proof(&[&txid], None), &[&txid]);
    let coins = list.take_asked().iter().filter(|q| **q == "coins").count();
    assert_eq!(coins, 3);
}

#[test]
fn what_the_node_cannot_answer() {
    let tx = transaction(1, 1);
    let txid = *tx.txid();
    let mut list = List::default();
    let hash = list.connect(1, &[transaction(100, 1), tx]);
    let list = Arc::new(list);
    let node = Node::new(&list, true);
    let proof = node.proof(&[&txid], None).unwrap();
    for (failure, code, message) in [
        (
            QueryError::NotServing,
            RpcErrorCode::InWarmup,
            "Waiting for the node",
        ),
        (
            QueryError::Overloaded,
            RpcErrorCode::InternalError,
            "Work queue depth exceeded",
        ),
        (
            QueryError::Interrupted,
            RpcErrorCode::ClientNotConnected,
            "Shutting down",
        ),
        (
            QueryError::BlockPruned,
            RpcErrorCode::MiscError,
            "Block not available (pruned data)",
        ),
        (
            QueryError::Failed("in words".into()),
            RpcErrorCode::MiscError,
            "in words",
        ),
    ] {
        *list.fails.lock().unwrap() = Some(failure);
        assert_eq!(node.proof(&[&txid], None), error(code, message));
        assert_eq!(node.proof(&[&txid], Some(&hash)), error(code, message));
        assert_eq!(node.verify(&proof), error(code, message));
    }
    // A proof that proves nothing is not looked up.
    let mut other = try_parse_hex(&proof).unwrap();
    other[40] ^= 1;
    assert_eq!(node.verify(&hex_str(&other)), Ok("[]".to_owned()));
}

/// A block whose transactions are not those its header commits to: Core's word for a block it cannot read.
#[test]
fn a_block_that_is_not_the_headers() {
    let tx = transaction(1, 1);
    let txid = *tx.txid();
    let mut list = List::default();
    let wrong = block_with_root(1, std::slice::from_ref(&tx), [7; 32]);
    let hash = *wrong.hash();
    list.blocks.insert(hash, wrong);
    // A byte behind its transactions.
    let mut bytes = block_with_root(2, &[tx], [0; 32]).bytes().to_vec();
    bytes.push(0);
    let junk_hash = BlockHash::from_bytes(rbw_chainlink::sha256d(&[&bytes[..80]]));
    let junk = RawBlock::unchecked(bytes, &junk_hash).unwrap();
    list.blocks.insert(junk_hash, junk);
    let list = Arc::new(list);
    let node = Node::new(&list, false);
    for hash in [hash, junk_hash] {
        assert_eq!(
            node.proof(&[&txid], Some(&hash)),
            error(RpcErrorCode::InternalError, "Can't read block from disk")
        );
    }
}

/// `core:src/rpc/txoutproof.cpp:165-175`: the proof is good and the block is not on the active chain, or has another
/// number of transactions than the proof says.
#[test]
fn proofs_of_other_blocks() {
    let (tx, other) = (transaction(1, 1), transaction(2, 1));
    let txid = *tx.txid();
    let build = |change: fn(&mut List, BlockHash)| {
        let mut list = List::default();
        let hash = list.connect(1, &[transaction(100, 1), tx.clone(), other.clone()]);
        change(&mut list, hash);
        Node::new(&Arc::new(list), false)
    };
    let node = build(|_, _| {});
    let proof = node.proof(&[&txid], None).unwrap();
    node.proves(Ok(proof.clone()), &[&txid]);
    let not_found = || {
        error(
            RpcErrorCode::InvalidAddressOrKey,
            "Block not found in chain",
        )
    };
    assert_eq!(
        build(|list, hash| {
            list.stale.insert(hash);
        })
        .verify(&proof),
        not_found()
    );
    assert_eq!(
        build(|list, hash| {
            list.headers_only.insert(hash);
        })
        .verify(&proof),
        not_found()
    );
    assert_eq!(
        build(|list, _| list.blocks.clear()).verify(&proof),
        not_found()
    );
    // A block of three that is proved as one of four: the same tree.
    let four = format!("{}04{}", &proof[..160], &proof[162..]);
    assert_eq!(node.verify(&four), Ok("[]".to_owned()));
    // A header of zeros where the root is, and a tree that is none: Core takes the two for the same and looks the
    // block up.
    let zeros = format!("{}000000000000", "00".repeat(80));
    assert_eq!(node.verify(&zeros), not_found());
}

#[test]
fn parameters() {
    let node = Node::new(&Arc::new(List::default()), false);
    for (params, code, start) in [
        ("[]", RpcErrorCode::MiscError, "gettxoutproof"),
        ("[\"00\"]", RpcErrorCode::TypeError, "Wrong type passed"),
        (
            "[[1]]",
            RpcErrorCode::TypeError,
            "JSON value of type number",
        ),
        ("[[\"00\"],7]", RpcErrorCode::TypeError, "Wrong type passed"),
    ] {
        let failed = node.call("gettxoutproof", params).unwrap_err();
        let message = String::from_utf8(failed.message).unwrap();
        assert!(
            failed.code == code && message.starts_with(start),
            "{params}: {message}"
        );
    }
    for (params, code, message) in [
        (
            "[\"0\"]",
            RpcErrorCode::InvalidParameter,
            "proof must be hexadecimal string (not '0')",
        ),
        (
            "[\"xy\"]",
            RpcErrorCode::InvalidParameter,
            "proof must be hexadecimal string (not 'xy')",
        ),
        (
            "[\"\"]",
            RpcErrorCode::InvalidParameter,
            "proof must be hexadecimal string (not '')",
        ),
        (
            "[\"00\"]",
            RpcErrorCode::MiscError,
            "SpanReader::read(): end of data: iostream error",
        ),
    ] {
        assert_eq!(
            node.call("verifytxoutproof", params),
            error(code, message),
            "{params}"
        );
    }
    let json = Value::read("{\"txids\":[]}").unwrap();
    assert_eq!(
        node.call("gettxoutproof", &String::from_utf8(json.write()).unwrap()),
        error(
            RpcErrorCode::InvalidParameter,
            "Parameter 'txids' cannot be empty"
        )
    );
}
