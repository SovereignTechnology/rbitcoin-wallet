//! `getdescriptoractivity` and `scanblocks` over a chain in a list: the cases of
//! `core:test/functional/rpc_getdescriptoractivity.py` and `core:test/functional/rpc_scanblocks.py`, with the events
//! compared whole, and what they leave out.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::mpsc::channel;
use std::thread;

use common::{Gate, List, PATIENCE};
use rbw_chainlink::{BasicFilter, BlockHash, QueryError, RawTransaction, Txid};
use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::key_io::encode_destination;
use rbw_keys::opcode::OP_CHECKSIG;
use rbw_keys::params::REGTEST;
use rbw_keys::{Key, OutPoint, Script, Transaction, TxIn, TxOut};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_util::Util;
use rbw_worker::{Call, Handler};

fn call(util: &Util<List>, method: &str, params: &str) -> Result<Value, RpcError> {
    let call = Call {
        method: method.into(),
        user: b"user".to_vec(),
        peer: None,
        wallet: None,
        file: None,
        params: params.into(),
    };
    util.call(&call)
        .map(|result| Value::read(result).expect("a result is JSON"))
}

fn refused(util: &Util<List>, method: &str, params: &str) -> (RpcErrorCode, String) {
    let error = call(util, method, params).unwrap_err();
    (error.code, String::from_utf8(error.message).unwrap())
}

fn key(byte: u8) -> Key {
    Key::from_slice(&[byte; 32], true).unwrap()
}

fn destination(byte: u8) -> Destination {
    Destination::witness_v0_key_hash(&key(byte).pub_key())
}

fn script(byte: u8) -> Script {
    script_for_destination(&destination(byte))
}

fn address(byte: u8) -> String {
    encode_destination(&destination(byte), &REGTEST)
}

/// `["addr(…)", …]`.
fn objects(bytes: &[u8]) -> String {
    let all: Vec<String> = bytes
        .iter()
        .map(|byte| format!("\"addr({})\"", address(*byte)))
        .collect();
    format!("[{}]", all.join(","))
}

fn output(value: i64, script: Script) -> TxOut {
    TxOut {
        value,
        script_pub_key: script,
    }
}

fn coinbase(height: u8, script: Script) -> Transaction {
    Transaction {
        inputs: vec![TxIn {
            script_sig: Script::from([1, height].as_slice()),
            ..TxIn::default()
        }],
        outputs: vec![output(5_000_000_000, script)],
        ..Transaction::default()
    }
}

/// A transaction that spends these outputs.
fn spending(of: &[(&Transaction, u32)], outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        inputs: of
            .iter()
            .map(|(transaction, index)| TxIn {
                prevout: OutPoint {
                    txid: transaction.txid(),
                    index: *index,
                },
                ..TxIn::default()
            })
            .collect(),
        outputs,
        ..Transaction::default()
    }
}

fn raw(transaction: &Transaction) -> RawTransaction {
    RawTransaction::checked(transaction.to_bytes(), &txid(transaction)).unwrap()
}

fn txid(transaction: &Transaction) -> Txid {
    Txid::from_bytes(transaction.txid().0)
}

/// Mines these, after a coinbase that nobody looks for.
fn mine(list: &mut List, transactions: &[&Transaction]) -> BlockHash {
    let height = u8::try_from(list.active.len()).unwrap();
    let mut all = vec![raw(&coinbase(height, script(0x7f)))];
    all.extend(transactions.iter().map(|transaction| raw(transaction)));
    list.connect(height.into(), &all)
}

/// A chain of a first block and one whose coinbase pays the key.
fn chain(byte: u8) -> (List, Transaction) {
    let mut list = List::default();
    mine(&mut list, &[]);
    let funds = coinbase(0xff, script(byte));
    list.connect(1000, &[raw(&funds)]);
    (list, funds)
}

fn node(list: List) -> Util<List> {
    Util::new(&REGTEST, list, false)
}

fn activity(util: &Util<List>, blocks: &[BlockHash], objects: &str, mempool: &str) -> Vec<Value> {
    let blocks: Vec<String> = blocks
        .iter()
        .map(|hash| format!("\"{}\"", hash.to_hex()))
        .collect();
    let params = format!("[[{}],{objects}{mempool}]", blocks.join(","));
    let result = call(util, "getdescriptoractivity", &params).unwrap();
    assert_eq!(result.keys(), [b"activity".to_vec()]);
    result.find_value("activity").values().to_vec()
}

fn member(value: &Value, name: &str) -> String {
    let value = value.find_value(name);
    value.val_str().unwrap().to_owned()
}

fn names(value: &Value) -> Vec<&str> {
    value
        .keys()
        .iter()
        .map(|key| std::str::from_utf8(key).unwrap())
        .collect()
}

// ---- getdescriptoractivity --------------------------------------------------------------------------------------------

#[test]
fn nothing_happened() {
    let (list, _) = chain(1);
    let tip = *list.active.last().unwrap();
    let util = node(list);
    assert!(activity(&util, &[], &objects(&[2]), ",true").is_empty());
    assert!(activity(&util, &[tip], &objects(&[2]), "").is_empty());
    assert!(activity(&util, &[tip], "[]", "").is_empty());
}

#[test]
fn a_receive_in_a_block() {
    let (mut list, funds) = chain(1);
    let paying = spending(
        &[(&funds, 0)],
        vec![output(1000, script(3)), output(100_000_000, script(2))],
    );
    let hash = mine(&mut list, &[&paying]);
    let util = node(list);
    let found = activity(&util, &[hash], &objects(&[2]), ",true");
    let [event] = found.as_slice() else {
        panic!("{} events", found.len());
    };
    assert_eq!(
        names(event),
        [
            "type",
            "amount",
            "blockhash",
            "height",
            "txid",
            "vout",
            "output_spk"
        ]
    );
    assert_eq!(member(event, "type"), "receive");
    assert_eq!(member(event, "amount"), "1.00000000");
    assert_eq!(member(event, "blockhash"), hash.to_hex());
    assert_eq!(member(event, "height"), "2");
    assert_eq!(member(event, "txid"), paying.txid().to_string());
    assert_eq!(member(event, "vout"), "1");
    let spk = event.find_value("output_spk");
    assert_eq!(names(spk), ["asm", "desc", "hex", "address", "type"]);
    assert_eq!(member(spk, "hex"), hex_str(script(2).as_bytes()));
    assert_eq!(member(spk, "address"), address(2));
    assert_eq!(member(spk, "type"), "witness_v0_keyhash");
}

/// Several scripts, several times, in any order.
#[test]
fn several_addresses() {
    let (mut list, funds) = chain(1);
    let paying = spending(
        &[(&funds, 0)],
        vec![
            output(1, script(2)),
            output(2, script(3)),
            output(3, script(2)),
        ],
    );
    let hash = mine(&mut list, &[&paying]);
    let util = node(list);
    let found = activity(&util, &[hash], &objects(&[2, 3]), "");
    let amounts: Vec<String> = found.iter().map(|it| member(it, "amount")).collect();
    assert_eq!(amounts, ["0.00000001", "0.00000002", "0.00000003"]);
    for objects in [objects(&[3, 2]), objects(&[2, 2, 3, 2])] {
        assert_eq!(activity(&util, &[hash], &objects, ""), found);
    }
}

#[test]
fn a_receive_and_then_a_spend() {
    let (mut list, funds) = chain(1);
    let one = spending(&[(&funds, 0)], vec![output(400, script(1))]);
    let first = mine(&mut list, &[&one]);
    let two = spending(
        &[(&one, 0)],
        vec![output(0, script(9)), output(300, script(1))],
    );
    let second = mine(&mut list, &[&two]);
    let util = node(list);
    let found = activity(&util, &[first, second], &objects(&[1]), "");
    let kinds: Vec<String> = found.iter().map(|it| member(it, "type")).collect();
    assert_eq!(kinds, ["spend", "receive", "spend", "receive"]);
    let spend = &found[2];
    assert_eq!(
        names(spend),
        [
            "type",
            "amount",
            "blockhash",
            "height",
            "spend_txid",
            "spend_vin",
            "prevout_txid",
            "prevout_vout",
            "prevout_spk"
        ]
    );
    assert_eq!(member(spend, "amount"), "0.00000400");
    assert_eq!(member(spend, "blockhash"), second.to_hex());
    assert_eq!(member(spend, "height"), "3");
    assert_eq!(member(spend, "spend_txid"), two.txid().to_string());
    assert_eq!(member(spend, "spend_vin"), "0");
    assert_eq!(member(spend, "prevout_txid"), one.txid().to_string());
    assert_eq!(member(spend, "prevout_vout"), "0");
    assert_eq!(
        member(spend.find_value("prevout_spk"), "address"),
        address(1)
    );
    // By height, each block once.
    for blocks in [&[second, first][..], &[first, second, second]] {
        assert_eq!(activity(&util, blocks, &objects(&[1]), ""), found);
    }
}

/// An output that is spent in its own block, and inputs of which only some are looked for.
#[test]
fn within_a_block() {
    let (mut list, funds) = chain(1);
    let one = spending(
        &[(&funds, 0)],
        vec![output(10, script(2)), output(20, script(3))],
    );
    let two = spending(&[(&one, 1), (&one, 0)], vec![output(25, script(4))]);
    let hash = mine(&mut list, &[&one, &two]);
    let util = node(list);
    let found = activity(&util, &[hash], &objects(&[2, 4]), "");
    let seen: Vec<(String, String)> = found
        .iter()
        .map(|it| (member(it, "type"), member(it, "amount")))
        .collect();
    let expected = [
        ("receive", "0.00000010"),
        ("spend", "0.00000010"),
        ("receive", "0.00000025"),
    ];
    assert!(
        seen.iter()
            .map(|(kind, amount)| (kind.as_str(), amount.as_str()))
            .eq(expected)
    );
    assert_eq!(member(&found[1], "spend_vin"), "1");
    assert_eq!(member(&found[1], "prevout_vout"), "0");
}

#[test]
fn a_script_without_an_address() {
    let public = key(5).pub_key();
    let p2pk = Script::new().data(public.as_bytes()).op(OP_CHECKSIG);
    let (mut list, funds) = chain(1);
    let one = spending(&[(&funds, 0)], vec![output(500, p2pk.clone())]);
    mine(&mut list, &[&one]);
    let two = spending(&[(&one, 0)], vec![output(400, p2pk)]);
    let hash = mine(&mut list, &[&two]);
    let util = node(list);
    let object = format!("[\"pk({})\"]", hex_str(public.as_bytes()));
    let found = activity(&util, &[hash], &object, ",false");
    assert_eq!(found.len(), 2);
    assert_eq!(member(&found[0], "type"), "spend");
    assert_eq!(member(&found[0], "amount"), "0.00000500");
    let spk = found[0].find_value("prevout_spk");
    assert_eq!(names(spk), ["asm", "desc", "hex", "type"]);
    assert_eq!(member(&found[1], "type"), "receive");
    let spk = found[1].find_value("output_spk");
    assert_eq!(names(spk), ["asm", "desc", "hex", "type"]);
}

#[test]
fn the_mempool() {
    let (mut list, funds) = chain(1);
    let parent = spending(&[(&funds, 0)], vec![output(700, script(2))]);
    let child = spending(&[(&parent, 0)], vec![output(600, script(3))]);
    for transaction in [&parent, &child] {
        list.transactions
            .insert(txid(transaction), raw(transaction));
    }
    // One that has left since.
    list.mempool = Some(vec![
        txid(&parent),
        Txid::from_bytes([0x99; 32]),
        txid(&child),
    ]);
    let util = node(list);
    let found = activity(&util, &[], &objects(&[1, 2, 3]), "");
    let seen: Vec<(String, String)> = found
        .iter()
        .map(|it| (member(it, "type"), member(it, "amount")))
        .collect();
    let expected = [
        ("spend", "50.00000000"),
        ("receive", "0.00000700"),
        ("spend", "0.00000700"),
        ("receive", "0.00000600"),
    ];
    assert!(
        seen.iter()
            .map(|(kind, amount)| (kind.as_str(), amount.as_str()))
            .eq(expected)
    );
    assert!(
        found
            .iter()
            .all(|it| !it.exists("blockhash") && !it.exists("height"))
    );
    assert_eq!(member(&found[2], "spend_txid"), child.txid().to_string());
    assert_eq!(member(&found[2], "prevout_txid"), parent.txid().to_string());
    assert!(activity(&util, &[], &objects(&[1, 2, 3]), ",false").is_empty());
}

/// Both, the blocks first; and a node that has no mempool to show.
#[test]
fn confirmed_and_not() {
    let (mut list, funds) = chain(1);
    let confirmed = spending(
        &[(&funds, 0)],
        vec![output(700, script(2)), output(600, script(1))],
    );
    let hash = mine(&mut list, &[&confirmed]);
    let pending = spending(&[(&confirmed, 1)], vec![output(500, script(3))]);
    list.transactions.insert(txid(&pending), raw(&pending));
    list.mempool = Some(vec![txid(&pending)]);
    let util = node(list);
    let found = activity(&util, &[hash], &objects(&[2, 3]), ",true");
    assert_eq!(found.len(), 2);
    assert_eq!(member(&found[0], "txid"), confirmed.txid().to_string());
    assert!(found[0].exists("height"));
    assert_eq!(member(&found[1], "txid"), pending.txid().to_string());
    assert!(!found[1].exists("height"));

    let (list, _) = chain(1);
    assert!(list.mempool.is_none());
    assert!(activity(&node(list), &[], &objects(&[1]), ",true").is_empty());
}

#[test]
fn activity_is_refused() {
    let (mut list, funds) = chain(1);
    let tip = *list.active.last().unwrap();
    let unknown_parent = spending(&[(&coinbase(0x33, script(2)), 0)], Vec::new());
    let incomplete = mine(&mut list, &[&unknown_parent]);
    let stale = mine(&mut list, &[&spending(&[(&funds, 0)], Vec::new())]);
    list.stale.insert(stale);
    let unavailable = mine(&mut list, &[]);
    list.headers_only.insert(unavailable);
    let util = node(list);
    let refused = |blocks: &str, objects: &str| {
        refused(
            &util,
            "getdescriptoractivity",
            &format!("[{blocks},{objects}]"),
        )
    };
    let quoted = |hash: &BlockHash| format!("[\"{}\"]", hash.to_hex());
    let some = objects(&[1]);
    let misc = RpcErrorCode::MiscError;
    let invalid = RpcErrorCode::InvalidParameter;
    let not_found = RpcErrorCode::InvalidAddressOrKey;
    assert_eq!(
        refused(&format!("[\"{}\"]", "00".repeat(32)), &some),
        (not_found, "Block not found".to_owned())
    );
    for off_chain in [&stale, &unavailable] {
        assert_eq!(
            refused(&quoted(off_chain), &some),
            (invalid, "Block is not in main chain".to_owned())
        );
    }
    assert_eq!(
        refused(&quoted(&incomplete), &some),
        (misc, "Can't read undo data from disk".to_owned())
    );
    let (code, message) = refused(&quoted(&tip), "[\"addrx(a)\"]");
    assert_eq!(code, not_found);
    assert!(message.contains("is not a valid descriptor"), "{message}");
    let (code, message) = refused("[\"00\"]", &some);
    assert_eq!(code, invalid);
    assert!(message.starts_with("blockhash must be of length 64"));

    for params in ["[]", "[[]]"] {
        let error = call(&util, "getdescriptoractivity", params).unwrap_err();
        assert_eq!(error.code, misc);
        let message = String::from_utf8(error.message).unwrap();
        assert!(message.contains("getdescriptoractivity"));
    }
    *util.chain().fails.lock().unwrap() = Some(QueryError::NotServing);
    assert_eq!(
        refused("[]", &some).0,
        RpcErrorCode::InWarmup,
        "the mempool is asked for"
    );
}

// ---- scanblocks ---------------------------------------------------------------------------------------------------------

/// A chain of `len` blocks with an index. The blocks at these heights pay the key; `spent_at` spends what the first paid.
fn filtered(len: u8, paid_at: &[u8], spent_at: Option<u8>) -> List {
    let mut list = List::default();
    let mut filters = HashMap::new();
    let mut first = None;
    for height in 0..len {
        let pays = paid_at.contains(&height);
        let payee = script(if pays { 1 } else { 0x7f });
        let funds = coinbase(height, payee.clone());
        let mut all = vec![raw(&funds)];
        let mut scripts = vec![payee];
        if spent_at == Some(height) {
            let spend = spending(&[(first.as_ref().unwrap(), 0)], vec![output(1, script(8))]);
            all.push(raw(&spend));
            scripts.extend([script(1), script(8)]);
        }
        if pays && first.is_none() {
            first = Some(funds);
        }
        let hash = list.connect(height.into(), &all);
        let scripts = scripts.iter().map(|script| script.as_bytes());
        filters.insert(hash, BasicFilter::of_scripts(scripts, &hash));
    }
    list.filters = Some(filters);
    list
}

/// `start` with these arguments after the scan objects: from, to, the heights of the blocks, and whether it completed.
fn scan(util: &Util<List>, arguments: &str) -> (u32, u32, Vec<usize>, bool) {
    let params = format!("[\"start\",{}{arguments}]", objects(&[1]));
    let result = call(util, "scanblocks", &params).unwrap();
    assert_eq!(
        names(&result),
        ["from_height", "to_height", "relevant_blocks", "completed"]
    );
    let active = &util.chain().active;
    let blocks = result
        .find_value("relevant_blocks")
        .values()
        .iter()
        .map(|hash| {
            let hash = hash.get_str().unwrap();
            active.iter().position(|it| it.to_hex() == hash).unwrap()
        })
        .collect();
    (
        result.find_value("from_height").get_int().unwrap(),
        result.find_value("to_height").get_int().unwrap(),
        blocks,
        result.find_value("completed").is_true(),
    )
}

#[test]
fn relevant_blocks() {
    let util = node(filtered(130, &[4, 49, 50, 51, 129], Some(100)));
    let all = vec![4, 49, 50, 51, 100, 129];
    assert_eq!(scan(&util, ""), (0, 129, all.clone(), true));
    for (arguments, from, to, expected) in [
        (",0", 0, 129, all.clone()),
        (",null,null,\"basic\"", 0, 129, all),
        (",50", 50, 129, vec![50, 51, 100, 129]),
        (",4,51", 4, 51, vec![4, 49, 50, 51]),
        (",5,48", 5, 48, vec![]),
        (",100,100", 100, 100, vec![100]),
        (",129", 129, 129, vec![129]),
        (",0,0", 0, 0, vec![]),
        // As many as one question takes, and one more.
        (",1,50", 1, 50, vec![4, 49, 50]),
        (",1,51", 1, 51, vec![4, 49, 50, 51]),
    ] {
        assert_eq!(
            scan(&util, arguments),
            (from, to, expected, true),
            "{arguments}"
        );
    }
    // No scripts, no blocks.
    let result = call(&util, "scanblocks", "[\"start\",[]]").unwrap();
    assert!(result.find_value("relevant_blocks").is_empty());
}

/// "Check that false positives are included in the result now", and that they are not when that is asked for.
#[test]
fn false_positives() {
    let mut list = filtered(20, &[3, 7], Some(12));
    let wrong = list.active[15];
    let filters = list.filters.as_mut().unwrap();
    filters.insert(
        wrong,
        BasicFilter::of_scripts([script(1).as_bytes()], &wrong),
    );
    let util = node(list);
    assert_eq!(scan(&util, "").2, [3, 7, 12, 15]);
    let checked = ",0,19,\"basic\",{\"filter_false_positives\":true}";
    assert_eq!(scan(&util, checked).2, [3, 7, 12]);
    let not = ",0,19,\"basic\",{\"filter_false_positives\":false}";
    assert_eq!(scan(&util, not).2, [3, 7, 12, 15]);
}

/// The index is behind: the blocks themselves say.
#[test]
fn blocks_without_a_filter() {
    let mut list = filtered(20, &[3, 18], Some(19));
    let without: Vec<BlockHash> = list.active[17..].to_vec();
    let filters = list.filters.as_mut().unwrap();
    for hash in &without {
        filters.remove(hash).unwrap();
    }
    assert_eq!(scan(&node(list), "").2, [3, 18, 19]);
}

#[test]
fn scans_are_refused() {
    let util = node(filtered(20, &[3], None));
    let some = objects(&[1]);
    let misc = RpcErrorCode::MiscError;
    for (params, code, message) in [
        (
            "[\"start\"]".to_owned(),
            misc,
            "scanobjects argument is required for the start action",
        ),
        (
            "[\"other\"]".to_owned(),
            RpcErrorCode::InvalidParameter,
            "Invalid action 'other'",
        ),
        (
            format!("[\"start\",{some},0,10,\"extended\"]"),
            RpcErrorCode::InvalidAddressOrKey,
            "Unknown filtertype",
        ),
        (
            format!("[\"start\",{some},20]"),
            misc,
            "Invalid start_height",
        ),
        (
            format!("[\"start\",{some},-1]"),
            misc,
            "Invalid start_height",
        ),
        (
            format!("[\"start\",{some},10,9]"),
            misc,
            "Invalid stop_height",
        ),
        (
            format!("[\"start\",{some},10,20]"),
            misc,
            "Invalid stop_height",
        ),
        (
            format!("[\"start\",{some},10,-1]"),
            misc,
            "Invalid stop_height",
        ),
    ] {
        assert_eq!(
            refused(&util, "scanblocks", &params),
            (code, message.to_owned()),
            "{params}"
        );
    }
    let (code, _) = refused(&util, "scanblocks", "[\"start\",[\"noaddr(a)\"]]");
    assert_eq!(code, RpcErrorCode::InvalidAddressOrKey);
    // None of them is in progress any more.
    assert!(call(&util, "scanblocks", "[\"status\"]").unwrap().is_null());
    assert!(call(&util, "scanblocks", "[\"abort\"]").unwrap().is_false());

    let mut list = filtered(20, &[3], None);
    list.filters = None;
    assert_eq!(
        refused(&node(list), "scanblocks", &format!("[\"start\",{some}]")),
        (misc, "Index is not enabled for filtertype basic".to_owned())
    );
}

#[test]
fn one_scan_at_a_time() {
    let (asked_to, asked) = channel();
    let (go, go_to) = channel();
    let mut list = filtered(130, &[60, 110], None);
    list.gate = Some(Gate {
        asked: Mutex::new(asked_to),
        go: Mutex::new(go_to),
    });
    let util = node(list);
    thread::scope(|scope| {
        let running = scope.spawn(|| scan(&util, ",10"));
        asked.recv_timeout(PATIENCE).unwrap();
        let status = call(&util, "scanblocks", "[\"status\"]").unwrap();
        assert_eq!(status.find_value("progress").get_int(), Ok(0));
        assert_eq!(status.find_value("current_height").get_int(), Ok(10));
        assert_eq!(
            refused(
                &util,
                "scanblocks",
                &format!("[\"start\",{}]", objects(&[1]))
            ),
            (
                RpcErrorCode::InvalidParameter,
                "Scan already in progress, use action \"abort\" or \"status\"".to_owned()
            )
        );
        go.send(()).unwrap();
        asked.recv_timeout(PATIENCE).unwrap();
        let status = call(&util, "scanblocks", "[\"status\"]").unwrap();
        // 49 of 119.
        assert_eq!(status.find_value("progress").get_int(), Ok(41));
        assert_eq!(status.find_value("current_height").get_int(), Ok(59));
        // The other kind of scan is another.
        let other = call(&util, "scantxoutset", "[\"status\"]").unwrap();
        assert!(other.is_null());
        assert!(call(&util, "scanblocks", "[\"abort\"]").unwrap().is_true());
        go.send(()).unwrap();
        // It ends after what it had asked for.
        assert_eq!(running.join().unwrap(), (10, 109, vec![60], false));
    });
    assert!(call(&util, "scanblocks", "[\"status\"]").unwrap().is_null());

    // The next one is not aborted.
    thread::scope(|scope| {
        let running = scope.spawn(|| scan(&util, ",100"));
        asked.recv_timeout(PATIENCE).unwrap();
        go.send(()).unwrap();
        assert_eq!(running.join().unwrap(), (100, 129, vec![110], true));
    });
}

/// The calls in progress are to end.
#[test]
fn an_interrupted_scan() {
    let (asked_to, asked) = channel();
    let (go, go_to) = channel();
    let mut list = filtered(130, &[60], None);
    list.gate = Some(Gate {
        asked: Mutex::new(asked_to),
        go: Mutex::new(go_to),
    });
    let util = node(list);
    let params = format!("[\"start\",{}]", objects(&[1]));
    thread::scope(|scope| {
        let running = scope.spawn(|| refused(&util, "scanblocks", &params));
        asked.recv_timeout(PATIENCE).unwrap();
        util.interrupt();
        go.send(()).unwrap();
        assert_eq!(
            running.join().unwrap(),
            (RpcErrorCode::ClientNotConnected, "Shutting down".to_owned())
        );
    });
}
