//! The RPCs of PSBTs over a chain in a list: `rpc_psbt.json` in the roles that `core:test/functional/rpc_psbt.py` gives it,
//! those of that script's cases that need no wallet, and what they leave out.
//!
//! A transaction that a method calls complete has been verified by it. Not here, as no node takes part:
//! `testmempoolaccept` and `sendrawtransaction`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;

use common::List;
use rbw_chainlink::{QueryError, RawTransaction};
use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::hash::sha256;
use rbw_keys::key_io::{encode_destination, encode_secret};
use rbw_keys::params::REGTEST;
use rbw_keys::transaction::{decode_hex_tx, encode_hex_tx};
use rbw_keys::{Key, Script, Transaction, TxIn, TxOut};
use rbw_psbt::{PartiallySignedTransaction, PsbtVersion, decode_base64_psbt};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_util::Util;
use rbw_worker::{Call, Handler};

const VECTORS: &str =
    include_str!("../../rbw-psbt/tests/data/core-32.1/functional-data/rpc_psbt.json");
/// Of `crates/rbw-psbt/tests/data/core-32.1/functional-data/PROVENANCE.md`.
const VECTORS_SHA256: &str = "ec2ad6233093ac84389af075157a60c6f341f9a760f3f8a63039034a19937075";

fn call_on(util: &Util<List>, method: &str, params: &str) -> Result<Value, RpcError> {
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

/// Without a chain.
fn call(method: &str, params: &str) -> Result<Value, RpcError> {
    let util = Util::new(&REGTEST, List::default(), false);
    call_on(&util, method, params)
}

fn refused(method: &str, params: &str) -> (RpcErrorCode, String) {
    refusal(call(method, params).unwrap_err())
}

fn refusal(error: RpcError) -> (RpcErrorCode, String) {
    (error.code, String::from_utf8(error.message).unwrap())
}

fn text(value: &Value) -> String {
    value.get_str().unwrap().to_owned()
}

fn json(value: &Value) -> String {
    String::from_utf8(value.write()).unwrap()
}

fn quoted(text: &str) -> String {
    format!("[\"{text}\"]")
}

fn decode(psbt: &str) -> Value {
    call("decodepsbt", &quoted(psbt)).unwrap()
}

fn vectors(name: &str) -> Vec<Value> {
    assert_eq!(hex_str(&sha256(VECTORS.as_bytes())), VECTORS_SHA256);
    let document = Value::read(VECTORS).unwrap();
    let list = document.find_value(name).values().to_vec();
    assert!(!list.is_empty(), "{name}");
    list
}

/// `assert_raises_rpc_error` looks for a part of the message.
fn assert_not_decoded(method: &str, psbt: &str, part: &str) {
    let (code, message) = refused(method, &quoted(psbt));
    assert_eq!(code, RpcErrorCode::DeserializationError);
    assert!(message.contains(part), "{message}");
}

fn key(byte: u8) -> Key {
    Key::from_slice(&[byte; 32], true).unwrap()
}

fn wif(key: &Key) -> String {
    encode_secret(key, &REGTEST).expose().to_owned()
}

fn p2pkh(key: &Key) -> Destination {
    Destination::pub_key_hash(&key.pub_key())
}

fn p2wpkh(key: &Key) -> Destination {
    Destination::witness_v0_key_hash(&key.pub_key())
}

fn p2sh_p2wpkh(key: &Key) -> Destination {
    Destination::script_hash(&script_for_destination(&p2wpkh(key)))
}

fn address(destination: &Destination) -> String {
    encode_destination(destination, &REGTEST)
}

/// A transaction that pays these.
fn funding(seed: u32, outputs: &[(i64, Destination)]) -> Transaction {
    Transaction {
        inputs: vec![TxIn {
            sequence: seed,
            ..TxIn::default()
        }],
        outputs: outputs
            .iter()
            .map(|(value, destination)| TxOut {
                value: *value,
                script_pub_key: script_for_destination(destination),
            })
            .collect(),
        ..Transaction::default()
    }
}

fn raw(transaction: &Transaction) -> RawTransaction {
    let txid = rbw_chainlink::Txid::from_bytes(transaction.txid().0);
    RawTransaction::checked(transaction.to_bytes(), &txid).unwrap()
}

/// A node with these transactions in blocks, and those in its mempool.
fn node(blocks: &[&Transaction], mempool: &[&Transaction], tx_index: bool) -> Util<List> {
    let mut list = List::default();
    for (nonce, transaction) in (0..).zip(blocks) {
        list.connect(nonce, &[raw(transaction)]);
    }
    for transaction in mempool {
        let raw = raw(transaction);
        list.transactions.insert(*raw.txid(), raw);
    }
    Util::new(&REGTEST, list, tx_index)
}

/// `createpsbt` of all outputs of a transaction, as one output.
fn create(of: &Transaction, to: &Destination, amount: &str, version: u32) -> String {
    let inputs: Vec<String> = (0..of.outputs.len())
        .map(|vout| format!(r#"{{"txid":"{}","vout":{vout}}}"#, of.txid()))
        .collect();
    let params = format!(
        r#"[[{}],[{{"{}":{amount}}}],0,true,null,{version}]"#,
        inputs.join(","),
        address(to)
    );
    text(&call("createpsbt", &params).unwrap())
}

fn keys_of(value: &Value) -> BTreeSet<String> {
    value
        .keys()
        .iter()
        .map(|key| String::from_utf8(key.clone()).unwrap())
        .collect()
}

/// `test_psbt_input_keys`.
fn assert_input_keys(psbt: &str, index: usize, others: &[&str]) {
    let mut expected: BTreeSet<String> = others.iter().map(|it| (*it).to_owned()).collect();
    for name in ["previous_txid", "previous_vout", "sequence"] {
        expected.insert(name.to_owned());
    }
    let decoded = decode(psbt);
    assert_eq!(keys_of(decoded.find_value("inputs").at(index)), expected);
}

// ---- rpc_psbt.json --------------------------------------------------------------------------------------------------

#[test]
fn invalid_vectors() {
    for vector in vectors("invalid") {
        assert_not_decoded("decodepsbt", &text(&vector), "TX decode failed");
    }
    for vector in vectors("invalid_with_msg") {
        let expected = format!("TX decode failed {}", text(vector.at(1)));
        assert_not_decoded("decodepsbt", &text(vector.at(0)), &expected);
    }
    assert_not_decoded(
        "decodepsbt",
        ";definitely not base64;",
        "TX decode failed invalid base64",
    );
}

#[test]
fn valid_vectors() {
    for vector in vectors("valid") {
        let decoded = decode(&text(&vector));
        let version = decoded.find_value("psbt_version").get_int::<u32>().unwrap();
        // Core's result schema has the first for version 0 and the second for version 2.
        assert_eq!(decoded.exists("tx"), version == 0);
        assert_eq!(decoded.exists("tx_version"), version == 2);
        assert_eq!(decoded.exists("input_count"), version == 2);
        for name in ["global_xpubs", "inputs", "outputs", "proprietary"] {
            assert!(decoded.find_value(name).is_array(), "{name}");
        }
        assert!(decoded.find_value("unknown").is_object());
    }
}

#[test]
fn role_vectors() {
    for vector in vectors("creator") {
        let params = format!(
            "[{},{},0,false,null,{}]",
            json(vector.find_value("inputs")),
            json(vector.find_value("outputs")),
            json(vector.find_value("version"))
        );
        assert_eq!(
            call("createpsbt", &params).unwrap(),
            *vector.find_value("result")
        );
    }
    for vector in vectors("combiner") {
        let params = format!("[{}]", json(vector.find_value("combine")));
        assert_eq!(
            call("combinepsbt", &params).unwrap(),
            *vector.find_value("result")
        );
    }
    for vector in vectors("finalizer") {
        let params = format!("[{},false]", json(vector.find_value("finalize")));
        let result = call("finalizepsbt", &params).unwrap();
        assert_eq!(result.find_value("psbt"), vector.find_value("result"));
        assert!(result.find_value("complete").is_true());
        assert!(!result.exists("hex"));
    }
    for vector in vectors("extractor") {
        let params = format!("[{},true]", json(vector.find_value("extract")));
        let result = call("finalizepsbt", &params).unwrap();
        assert_eq!(result.find_value("hex"), vector.find_value("result"));
        assert!(result.find_value("complete").is_true());
        assert!(!result.exists("psbt"));
    }
}

/// The signer's vectors. Core's test gives them to `walletprocesspsbt` of a wallet that has `combo()` of each key: what that
/// puts into a PSBT is what the same descriptors put into it here.
#[test]
fn signer_vectors() {
    for vector in vectors("signer") {
        let descriptors: Vec<String> = vector
            .find_value("privkeys")
            .values()
            .iter()
            .map(|key| format!("\"combo({})\"", text(key)))
            .collect();
        let psbt = text(vector.find_value("psbt"));
        let params = format!("[\"{psbt}\",[{}],\"ALL\"]", descriptors.join(","));
        let result = call("descriptorprocesspsbt", &params).unwrap();
        assert_eq!(result.find_value("psbt"), vector.find_value("result"));
    }
}

// ---- Creating, combining, joining -------------------------------------------------------------------------------------

#[test]
fn versions() {
    let funds = funding(0, &[(100_000, p2wpkh(&key(1)))]);
    let transaction = {
        let params = format!(
            r#"[[{{"txid":"{}","vout":0}}],{{"{}":0.0005}}]"#,
            funds.txid(),
            address(&p2wpkh(&key(2)))
        );
        text(&call("createrawtransaction", &params).unwrap())
    };
    for version in [0, 2] {
        let created = create(&funds, &p2wpkh(&key(2)), "0.0005", version);
        let params = format!("[\"{transaction}\",false,null,{version}]");
        let converted = call("converttopsbt", &params).unwrap();
        // The same transaction, but for the sequence that `createpsbt` was told.
        assert_eq!(text(&converted), created);
        let decoded = decode(&created);
        assert_eq!(decoded.find_value("psbt_version").get_int(), Ok(version));
    }
    // Two is what there is when nothing is said.
    let converted = call("converttopsbt", &quoted(&transaction)).unwrap();
    let decoded = decode(&text(&converted));
    assert_eq!(decoded.find_value("psbt_version").get_int(), Ok(2));

    let wrong = (
        RpcErrorCode::InvalidParameter,
        "The PSBT version can only be 2 or 0".to_owned(),
    );
    for version in ["1", "3"] {
        let params = format!("[\"{transaction}\",false,null,{version}]");
        assert_eq!(refused("converttopsbt", &params), wrong);
        let params = format!("[[],[],0,true,null,{version}]");
        assert_eq!(refused("createpsbt", &params), wrong);
    }
    let (code, _) = refused("createpsbt", "[[],[],0,true,null,-1]");
    assert_eq!(code, RpcErrorCode::MiscError);
}

#[test]
fn converting() {
    let mut transaction = funding(5, &[(1000, p2wpkh(&key(1)))]);
    transaction.inputs[0].prevout.index = 1;
    let plain = encode_hex_tx(&transaction);
    transaction.inputs[0].script_sig = Script::from([0x51].as_slice());
    let signed = encode_hex_tx(&transaction);
    let refusal = (
        RpcErrorCode::DeserializationError,
        "Inputs must not have scriptSigs and scriptWitnesses".to_owned(),
    );
    assert_eq!(refused("converttopsbt", &quoted(&signed)), refusal);
    assert_eq!(
        refused("converttopsbt", &format!("[\"{signed}\",false]")),
        refusal
    );
    assert_eq!(
        call("converttopsbt", &format!("[\"{signed}\",true]")).unwrap(),
        call("converttopsbt", &quoted(&plain)).unwrap()
    );

    transaction.inputs[0].script_sig = Script::new();
    transaction.inputs[0].witness = vec![vec![1]];
    let witness = encode_hex_tx(&transaction);
    assert_eq!(refused("converttopsbt", &quoted(&witness)), refusal);
    assert_eq!(
        call("converttopsbt", &format!("[\"{witness}\",true,true]")).unwrap(),
        call("converttopsbt", &quoted(&plain)).unwrap()
    );
    // It has a witness and is not read without one.
    let failed = (
        RpcErrorCode::DeserializationError,
        "TX decode failed".to_owned(),
    );
    assert_eq!(
        refused("converttopsbt", &format!("[\"{witness}\",true,false]")),
        failed
    );
    assert_eq!(refused("converttopsbt", "[\"00\"]"), failed);
    assert_eq!(refused("converttopsbt", "[\"x\"]"), failed);
}

#[test]
fn combining() {
    assert_eq!(
        refused("combinepsbt", "[[]]"),
        (
            RpcErrorCode::InvalidParameter,
            "Parameter 'txs' cannot be empty".to_owned()
        )
    );
    let funds = funding(0, &[(100_000, p2wpkh(&key(1)))]);
    let one = create(&funds, &p2wpkh(&key(2)), "0.0005", 0);
    let other = create(&funds, &p2wpkh(&key(2)), "0.0006", 0);
    assert_eq!(
        refused("combinepsbt", &format!("[[\"{one}\",\"{other}\"]]")),
        (
            RpcErrorCode::InvalidParameter,
            "PSBTs not compatible (different transactions)".to_owned()
        )
    );
    assert_eq!(
        text(&call("combinepsbt", &format!("[[\"{one}\",\"{one}\"]]")).unwrap()),
        one
    );
}

/// `test_psbt_roundtrip`: what is updated with nothing stays.
#[test]
fn doing_nothing() {
    let funds = funding(0, &[(100_000, p2wpkh(&key(1)))]);
    for version in [0, 2] {
        let psbt = create(&funds, &p2wpkh(&key(2)), "0.0005", version);
        let combined = call("combinepsbt", &format!("[[\"{psbt}\",\"{psbt}\"]]")).unwrap();
        let finalized = call("finalizepsbt", &quoted(&psbt)).unwrap();
        let updated = call("utxoupdatepsbt", &quoted(&psbt)).unwrap();
        let processed = call("descriptorprocesspsbt", &format!("[\"{psbt}\",[]]")).unwrap();
        for result in [
            &combined,
            finalized.find_value("psbt"),
            &updated,
            processed.find_value("psbt"),
        ] {
            assert_eq!(text(result), psbt);
        }
        assert!(finalized.find_value("complete").is_false());
        assert!(processed.find_value("complete").is_false());
        assert!(!processed.exists("hex"));
    }
}

#[test]
fn joining() {
    let one = funding(1, &[(10_000, p2wpkh(&key(1))), (10_000, p2pkh(&key(1)))]);
    let two = funding(2, &[(10_000, p2wpkh(&key(1)))]);
    let first = create(&one, &p2wpkh(&key(2)), "0.00015", 0);
    let second = create(&two, &p2wpkh(&key(3)), "0.00005", 0);
    let join = |psbts: &[&str]| {
        let texts: Vec<String> = psbts.iter().map(|psbt| format!("\"{psbt}\"")).collect();
        call("joinpsbts", &format!("[[{}]]", texts.join(",")))
    };
    let invalid = |message: &str| Err((RpcErrorCode::InvalidParameter, message.to_owned()));
    for psbts in [&[][..], &[first.as_str()]] {
        assert_eq!(
            join(psbts).map_err(refusal),
            invalid("At least two PSBTs are required to join PSBTs.")
        );
    }
    let newer = create(&two, &p2wpkh(&key(3)), "0.00005", 2);
    assert_eq!(
        join(&[&first, &newer]).map_err(refusal),
        invalid("joinpsbts only operates on version 0 PSBTs")
    );
    assert_eq!(
        join(&[&second, &second]).map_err(refusal),
        invalid(&format!("Input {}:0 exists in multiple PSBTs", two.txid()))
    );

    let joined = text(&join(&[&first, &second]).unwrap());
    let decoded = decode(&joined);
    assert_eq!(decoded.find_value("inputs").len(), 3);
    assert_eq!(decoded.find_value("outputs").len(), 2);
    // "10 attempts should be enough to get a shuffled join": one in 12 orders is the same.
    assert!((0..40).any(|_| text(&join(&[&first, &second]).unwrap()) != joined));

    // The first of two values for one key is kept, and both PSBTs' own records are.
    let with = |psbt: &str, records: &[(u8, u8)]| {
        let mut psbt = decode_base64_psbt(psbt).unwrap();
        for (key, value) in records {
            psbt.unknown.insert(vec![0x0f, *key], vec![*value]);
        }
        psbt.to_base64().unwrap()
    };
    let joined = join(&[
        &with(&first, &[(1, 0x11), (2, 0x12)]),
        &with(&second, &[(2, 0x22), (3, 0x23)]),
    ])
    .unwrap();
    let decoded = decode(&text(&joined));
    let unknown = decoded.find_value("unknown");
    assert_eq!(unknown.len(), 3);
    for (key, value) in [("0f01", "11"), ("0f02", "12"), ("0f03", "23")] {
        assert_eq!(unknown.find_value(key).get_str(), Ok(value));
    }
}

/// The version is the highest and the lock time the lowest.
#[test]
fn joined_versions_and_lock_times() {
    let psbt = |seed: u32, version: u32, lock_time: u32| {
        let transaction = Transaction {
            version,
            lock_time,
            ..funding(seed, &[(1000, p2wpkh(&key(1)))])
        };
        let mut transaction = transaction;
        transaction.inputs[0].prevout.index = seed;
        PartiallySignedTransaction::new(&transaction, PsbtVersion::V0)
            .to_base64()
            .unwrap()
    };
    for (versions, lock_times, expected) in [
        ([2, 3], [500, 400], (3, 400)),
        ([0, 0], [7, 9], (1, 7)),
        ([2, 1], [0, 9], (2, 0)),
    ] {
        let params = format!(
            "[[\"{}\",\"{}\"]]",
            psbt(1, versions[0], lock_times[0]),
            psbt(2, versions[1], lock_times[1])
        );
        let joined = text(&call("joinpsbts", &params).unwrap());
        let transaction = decode(&joined);
        let transaction = transaction.find_value("tx");
        assert_eq!(
            transaction.find_value("version").get_int(),
            Ok(expected.0),
            "{versions:?}"
        );
        assert_eq!(
            transaction.find_value("locktime").get_int(),
            Ok(expected.1),
            "{lock_times:?}"
        );
    }
}

// ---- Finalizing -------------------------------------------------------------------------------------------------------

/// "Test that PSBT inputs are being checked via script execution".
#[test]
fn finalizing_runs_the_scripts() {
    let transaction = Transaction {
        version: 2,
        inputs: vec![TxIn {
            prevout: rbw_keys::OutPoint {
                txid: rbw_keys::Txid([0xdd; 32]),
                index: 0,
            },
            sequence: 0,
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 0,
            script_pub_key: Script::new(),
        }],
        ..Transaction::default()
    };
    let finalize = |script: u8| {
        let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V0);
        psbt.inputs[0].witness_utxo = TxOut {
            value: 0,
            script_pub_key: Script::from([script].as_slice()),
        };
        call("finalizepsbt", &quoted(&psbt.to_base64().unwrap())).unwrap()
    };
    let result = finalize(0x51);
    assert!(result.find_value("complete").is_true());
    assert_eq!(
        result.find_value("hex").get_str(),
        Ok(concat!(
            "0200000001dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "0000000000000000000100000000000000000000000000"
        ))
    );
    // A script that is false.
    let result = finalize(0x00);
    assert!(result.find_value("complete").is_false());
    assert!(result.exists("psbt") && !result.exists("hex"));
}

// ---- Analyzing --------------------------------------------------------------------------------------------------------

#[test]
fn analyzing_core_cases() {
    for (psbt, next, error) in [
        (
            "cHNidP8BAJoCAAAAAljoeiG1ba8MI76OcHBFbDNvfLqlyHV5JPVFiHuyq911AAAAAAD/////g40EJ9DsZQpoqka7CwmK6kQiwHGyyng1Kgd5WdB86h0BAAAAAP////8CcKrwCAAAAAAWAEHYXCtx0AYLCcmIauuBXlCZHdoSTQDh9QUAAAAAFv8/wADXYP/7//////8JxOh0LR2HAI8AAAAAAAEBIADC6wsAAAAAF2oUt/X69ELjeX2nTof+fZ10l+OyAokDAQcJAwEHEAABAACAAAEBIADC6wsAAAAAF2oUt/X69ELjeX2nTof+fZ10l+OyAokDAQcJAwEHENkMak8AAAAA",
            "creator",
            Some("PSBT is not valid. Input 0 spends unspendable output"),
        ),
        (
            "cHNidP8BAHECAAAAAfA00BFgAm6tp86RowwH6BMImQNL5zXUcTT97XoLGz0BAAAAAAD/////AgD5ApUAAAAAFgAUKNw0x8HRctAgmvoevm4u1SbN7XL87QKVAAAAABYAFPck4gF7iL4NL4wtfRAKgQbghiTUAAAAAAABAR8AgIFq49AHABYAFJUDtxf2PHo641HEOBOAIvFMNTr2AAAA",
            "creator",
            Some("PSBT is not valid. Input 0 has invalid value"),
        ),
        (
            "cHNidP8BAHECAAAAAZYezcxdnbXoQCmrD79t/LzDgtUo9ERqixk8wgioAobrAAAAAAD9////AlDDAAAAAAAAFgAUy/UxxZuzZswcmFnN/E9DGSiHLUsuGPUFAAAAABYAFLsH5o0R38wXx+X2cCosTMCZnQ4baAAAAAABAR8A4fUFAAAAABYAFOBI2h5thf3+Lflb2LGCsVSZwsltIgIC/i4dtVARCRWtROG0HHoGcaVklzJUcwo5homgGkSNAnJHMEQCIGx7zKcMIGr7cEES9BR4Kdt/pzPTK3fKWcGyCJXb7MVnAiALOBgqlMH4GbC1HDh/HmylmO54fyEy4lKde7/BT/PWxwEBAwQBAAAAIgYC/i4dtVARCRWtROG0HHoGcaVklzJUcwo5homgGkSNAnIYDwVpQ1QAAIABAACAAAAAgAAAAAAAAAAAAAAiAgL+CIiB59NSCssOJRGiMYQK1chahgAaaJpIXE41Cyir+xgPBWlDVAAAgAEAAIAAAACAAQAAAAAAAAAA",
            "finalizer",
            None,
        ),
        (
            "cHNidP8BAHECAAAAAfA00BFgAm6tp86RowwH6BMImQNL5zXUcTT97XoLGz0BAAAAAAD/////AgCAgWrj0AcAFgAUKNw0x8HRctAgmvoevm4u1SbN7XL87QKVAAAAABYAFPck4gF7iL4NL4wtfRAKgQbghiTUAAAAAAABAR8A8gUqAQAAABYAFJUDtxf2PHo641HEOBOAIvFMNTr2AAAA",
            "creator",
            Some("PSBT is not valid. Output amount invalid"),
        ),
    ] {
        let analysis = call("analyzepsbt", &quoted(psbt)).unwrap();
        assert_eq!(analysis.find_value("next").get_str(), Ok(next));
        assert_eq!(analysis.find_value("error").get_str().ok(), error);
    }
    assert_not_decoded(
        "analyzepsbt",
        "cHNidP8BAJoCAAAAAkvEW8NnDtdNtDpsmze+Ht2LH35IJcKv00jKAlUs21RrAwAAAAD/////S8Rbw2cO1020OmybN74e3Ysffkglwq/TSMoCVSzbVGsBAAAAAP7///8CwLYClQAAAAAWABSNJKzjaUb3uOxixsvh1GGE3fW7zQD5ApUAAAAAFgAUKNw0x8HRctAgmvoevm4u1SbN7XIAAAAAAAEAnQIAAAACczMa321tVHuN4GKWKRncycI22aX3uXgwSFUKM2orjRsBAAAAAP7///9zMxrfbW1Ue43gYpYpGdzJwjbZpfe5eDBIVQozaiuNGwAAAAAA/v///wIA+QKVAAAAABl2qRT9zXUVA8Ls5iVqynLHe5/vSe1XyYisQM0ClQAAAAAWABRmWQUcjSjghQ8/uH4Bn/zkakwLtAAAAAAAAQEfQM0ClQAAAAAWABRmWQUcjSjghQ8/uH4Bn/zkakwLtAAAAA==",
        "TX decode failed",
    );
}

/// "Newly created PSBT needs UTXOs and updating", to "needs extracting": a P2SH-P2WPKH input of 7 and an output of 6.999.
#[test]
fn analyzing_step_by_step() {
    let owner = key(1);
    let funds = funding(0, &[(700_000_000, p2sh_p2wpkh(&owner))]);
    let node = node(&[], &[&funds], false);
    let psbt = create(&funds, &p2sh_p2wpkh(&key(2)), "6.999", 2);
    let analyzed = |psbt: &str| call("analyzepsbt", &quoted(psbt)).unwrap();

    let analysis = analyzed(&psbt);
    let input = analysis.find_value("inputs").at(0);
    assert!(input.find_value("has_utxo").is_false());
    assert!(input.find_value("is_final").is_false());
    assert_eq!(input.find_value("next").get_str(), Ok("updater"));
    assert_eq!(analysis.find_value("next").get_str(), Ok("updater"));
    assert!(!analysis.exists("fee") && !analysis.exists("estimated_vsize"));

    let public = hex_str(owner.pub_key().as_bytes());
    let params = format!("[\"{psbt}\",[\"sh(wpkh({public}))\"]]");
    let updated = text(&call_on(&node, "utxoupdatepsbt", &params).unwrap());
    let analysis = analyzed(&updated);
    let input = analysis.find_value("inputs").at(0);
    assert!(input.find_value("has_utxo").is_true());
    assert!(input.find_value("is_final").is_false());
    assert_eq!(input.find_value("next").get_str(), Ok("signer"));
    assert_eq!(analysis.find_value("next").get_str(), Ok("signer"));
    let program = hex_str(&owner.pub_key().id().0);
    let missing = input.find_value("missing");
    assert_eq!(keys_of(missing).len(), 1);
    assert_eq!(
        missing.find_value("signatures").at(0).get_str(),
        Ok(program.as_str())
    );
    assert_eq!(analysis.find_value("fee").val_str(), Some("0.00100000"));
    assert_eq!(analysis.find_value("estimated_vsize").get_int(), Ok(134));
    assert_eq!(
        analysis.find_value("estimated_feerate").val_str(),
        Some("0.00746268")
    );

    let params = format!("[\"{updated}\",[\"sh(wpkh({}))\"]]", wif(&owner));
    let signed = call_on(&node, "descriptorprocesspsbt", &params).unwrap();
    assert!(signed.find_value("complete").is_true());
    let analysis = analyzed(&text(signed.find_value("psbt")));
    let input = analysis.find_value("inputs").at(0);
    assert!(input.find_value("has_utxo").is_true());
    assert!(input.find_value("is_final").is_true());
    assert!(!input.exists("missing"));
    assert_eq!(analysis.find_value("next").get_str(), Ok("extractor"));
}

// ---- Decoding -----------------------------------------------------------------------------------------------------------

#[test]
fn decoding_version_0() {
    let funds = funding(0, &[(100_000, p2wpkh(&key(1))), (50_000, p2pkh(&key(1)))]);
    let node = node(&[], &[&funds], false);
    let psbt = create(&funds, &p2wpkh(&key(2)), "0.0014", 0);
    let updated = text(&call_on(&node, "utxoupdatepsbt", &quoted(&psbt)).unwrap());
    let decoded = decode(&updated);
    assert_eq!(
        decoded
            .keys()
            .iter()
            .map(|key| std::str::from_utf8(key).unwrap())
            .collect::<Vec<_>>(),
        [
            "tx",
            "global_xpubs",
            "psbt_version",
            "proprietary",
            "unknown",
            "inputs",
            "outputs",
            "fee"
        ]
    );
    assert_eq!(decoded.find_value("fee").val_str(), Some("0.00010000"));
    let transaction = decoded.find_value("tx");
    assert_eq!(transaction.find_value("vin").len(), 2);
    assert_eq!(
        transaction
            .find_value("vin")
            .at(0)
            .find_value("sequence")
            .get_int(),
        Ok(0xffff_fffd_u32)
    );
    let input = decoded.find_value("inputs").at(0);
    let witness_utxo = input.find_value("witness_utxo");
    assert_eq!(
        witness_utxo.find_value("amount").val_str(),
        Some("0.00100000")
    );
    let script = witness_utxo.find_value("scriptPubKey");
    assert_eq!(
        script.find_value("address").get_str(),
        Ok(address(&p2wpkh(&key(1))).as_str())
    );
    assert_eq!(
        script.find_value("type").get_str(),
        Ok("witness_v0_keyhash")
    );
    let other = decoded.find_value("inputs").at(1);
    assert!(!other.exists("witness_utxo"));
    let previous = other.find_value("non_witness_utxo");
    assert_eq!(
        previous.find_value("txid").get_str(),
        Ok(funds.txid().to_string().as_str())
    );
    // Neither the hex nor `previous_txid`, which version 2 has.
    assert!(!previous.exists("hex"));
    assert!(!other.exists("previous_txid"));
    assert_eq!(keys_of(decoded.find_value("outputs").at(0)).len(), 0);
}

#[test]
fn decoding_version_2() {
    let funds = funding(0, &[(100_000, p2wpkh(&key(1)))]);
    let decoded = decode(&create(&funds, &p2wpkh(&key(2)), "0.0005", 2));
    assert_eq!(decoded.find_value("tx_version").get_int(), Ok(2));
    assert_eq!(decoded.find_value("fallback_locktime").get_int(), Ok(0));
    assert_eq!(decoded.find_value("input_count").get_int(), Ok(1));
    assert_eq!(decoded.find_value("output_count").get_int(), Ok(1));
    assert!(!decoded.exists("fee"));
    let input = decoded.find_value("inputs").at(0);
    assert_eq!(
        input.find_value("previous_txid").get_str(),
        Ok(funds.txid().to_string().as_str())
    );
    assert_eq!(input.find_value("previous_vout").get_int(), Ok(0));
    assert_eq!(input.find_value("sequence").get_int(), Ok(0xffff_fffd_u32));
    let output = decoded.find_value("outputs").at(0);
    assert_eq!(output.find_value("amount").val_str(), Some("0.00050000"));
    let script = output.find_value("script");
    assert_eq!(
        keys_of(script),
        ["address", "asm", "desc", "hex", "type"]
            .map(str::to_owned)
            .into()
    );
}

/// `test_decodepsbt_long_sighash_type`, and the names.
#[test]
fn decoding_sighash_types() {
    let psbt = {
        let params = format!(
            r#"[[{{"txid":"{}","vout":0}}],[{{"data":"00"}}]]"#,
            "00".repeat(32)
        );
        text(&call("createpsbt", &params).unwrap())
    };
    for (sighash, name) in [
        (0x101, ""),
        (-1, ""),
        (0, ""),
        (0x82, "NONE|ANYONECANPAY"),
        (1, "ALL"),
        (2, "NONE"),
        (3, "SINGLE"),
        (4, ""),
        (0x81, "ALL|ANYONECANPAY"),
        (0x83, "SINGLE|ANYONECANPAY"),
    ] {
        let mut psbt = decode_base64_psbt(&psbt).unwrap();
        psbt.inputs[0].sighash_type = Some(sighash);
        let decoded = decode(&psbt.to_base64().unwrap());
        assert_eq!(
            decoded
                .find_value("inputs")
                .at(0)
                .find_value("sighash")
                .get_str(),
            Ok(name),
            "{sighash}"
        );
    }
}

/// No fee if an output is not known or a sum is not an amount.
#[test]
fn decoding_fees() {
    let transaction = |values: &[i64]| Transaction {
        version: 2,
        inputs: vec![
            TxIn {
                prevout: rbw_keys::OutPoint {
                    txid: rbw_keys::Txid([1; 32]),
                    index: 0,
                },
                ..TxIn::default()
            },
            TxIn {
                prevout: rbw_keys::OutPoint {
                    txid: rbw_keys::Txid([2; 32]),
                    index: 0,
                },
                ..TxIn::default()
            },
        ],
        outputs: values
            .iter()
            .map(|value| TxOut {
                value: *value,
                script_pub_key: Script::from([0x51].as_slice()),
            })
            .collect(),
        ..Transaction::default()
    };
    let max = 2_100_000_000_000_000;
    for (inputs, outputs, fee) in [
        ([Some(5), Some(6)], vec![4], Some("0.00000007")),
        // More goes out than comes in.
        ([Some(1), Some(1)], vec![4], Some("-0.00000002")),
        ([Some(5), None], vec![4], None),
        ([None, Some(5)], vec![4], None),
        ([Some(max), Some(0)], vec![max], Some("0.00000000")),
        ([Some(max), Some(1)], vec![4], None),
        ([Some(max + 1), Some(0)], vec![4], None),
        ([Some(5), Some(6)], vec![max, 1], None),
    ] {
        let mut psbt = PartiallySignedTransaction::new(&transaction(&outputs), PsbtVersion::V2);
        for (input, value) in psbt.inputs.iter_mut().zip(inputs) {
            if let Some(value) = value {
                input.witness_utxo = TxOut {
                    value,
                    script_pub_key: Script::from([0x51].as_slice()),
                };
            }
        }
        let decoded = decode(&psbt.to_base64().unwrap());
        assert_eq!(
            decoded
                .exists("fee")
                .then(|| decoded.find_value("fee").val_str()),
            fee.map(Some),
            "{inputs:?} {outputs:?}"
        );
    }
}

// ---- Updating and signing -----------------------------------------------------------------------------------------------

/// "Update a PSBT with UTXOs from the node", for transactions of the mempool.
#[test]
fn updating_from_the_mempool() {
    let owner = key(1);
    let public = hex_str(owner.pub_key().as_bytes());
    let funds = funding(
        0,
        &[
            (1_100_000_000, p2wpkh(&owner)),
            (1_100_000_000, p2pkh(&owner)),
            (1_100_000_000, p2sh_p2wpkh(&owner)),
        ],
    );
    let node = node(&[], &[&funds], false);
    let psbt = create(&funds, &p2wpkh(&key(2)), "32.999", 2);
    for index in 0..3 {
        assert_input_keys(&psbt, index, &[]);
    }
    let updated = text(&call_on(&node, "utxoupdatepsbt", &quoted(&psbt)).unwrap());
    assert_input_keys(&updated, 0, &["witness_utxo", "non_witness_utxo"]);
    assert_input_keys(&updated, 1, &["non_witness_utxo"]);
    assert_input_keys(&updated, 2, &["non_witness_utxo"]);

    let params =
        format!("[\"{psbt}\",[\"wpkh({public})\",\"pkh({public})\",\"sh(wpkh({public}))\"]]");
    let updated = text(&call_on(&node, "utxoupdatepsbt", &params).unwrap());
    assert_input_keys(
        &updated,
        0,
        &["witness_utxo", "non_witness_utxo", "bip32_derivs"],
    );
    assert_input_keys(&updated, 1, &["non_witness_utxo", "bip32_derivs"]);
    assert_input_keys(
        &updated,
        2,
        &[
            "witness_utxo",
            "non_witness_utxo",
            "bip32_derivs",
            "redeem_script",
        ],
    );

    // Private keys are not used.
    let params = format!("[\"{psbt}\",[\"wpkh({0})\",\"pkh({0})\"]]", wif(&owner));
    let updated = text(&call_on(&node, "utxoupdatepsbt", &params).unwrap());
    assert_input_keys(
        &updated,
        0,
        &["witness_utxo", "non_witness_utxo", "bip32_derivs"],
    );
    assert_input_keys(&updated, 1, &["non_witness_utxo", "bip32_derivs"]);
}

/// Of the chain Core has the outputs alone, unless there is a transaction index.
#[test]
fn updating_from_the_chain() {
    let owner = key(1);
    let funds = funding(0, &[(5000, p2wpkh(&owner)), (5000, p2pkh(&owner))]);
    let psbt = create(&funds, &p2wpkh(&key(2)), "0.00009", 2);
    let update =
        |node: &Util<List>| text(&call_on(node, "utxoupdatepsbt", &quoted(&psbt)).unwrap());
    let updated = update(&node(&[&funds], &[], false));
    assert_input_keys(&updated, 0, &["witness_utxo"]);
    assert_input_keys(&updated, 1, &[]);
    let updated = update(&node(&[&funds], &[], true));
    assert_input_keys(&updated, 0, &["witness_utxo", "non_witness_utxo"]);
    assert_input_keys(&updated, 1, &["non_witness_utxo"]);

    // Spent outputs are not there, but their transaction is.
    let spent = |tx_index: bool| {
        let mut list = List::default();
        let raw = raw(&funds);
        list.connect(0, std::slice::from_ref(&raw));
        list.spend(raw.txid());
        Util::new(&REGTEST, list, tx_index)
    };
    assert_eq!(update(&spent(false)), psbt);
    assert_input_keys(
        &update(&spent(true)),
        0,
        &["witness_utxo", "non_witness_utxo"],
    );

    // What the chain does not answer is an error, and no PSBT without it.
    let list = List {
        fails: std::sync::Mutex::new(Some(QueryError::NotServing)),
        ..List::default()
    };
    let util = Util::new(&REGTEST, list, false);
    assert!(call_on(&util, "utxoupdatepsbt", &quoted(&psbt)).is_err());
}

/// "Test descriptorprocesspsbt updates and signs a psbt with descriptors".
#[test]
fn processing() {
    let owner = key(1);
    let descriptor = format!("wpkh({})", wif(&owner));
    let funds = funding(0, &[(100_000_000, p2wpkh(&owner))]);
    let node = node(&[], &[&funds], false);
    let process = |psbt: &str, descriptor: &str, rest: &str| {
        let params = format!("[\"{psbt}\",[\"{descriptor}\"]{rest}]");
        call_on(&node, "descriptorprocesspsbt", &params)
    };

    // Outputs, without inputs as well.
    let outputs_only = {
        let params = format!("[[],[{{\"{}\":1}}]]", address(&p2wpkh(&owner)));
        text(&call("createpsbt", &params).unwrap())
    };
    for (psbt, inputs) in [
        (outputs_only, 0),
        (create(&funds, &p2wpkh(&owner), "1", 2), 1),
    ] {
        let processed = process(&psbt, &descriptor, ",\"DEFAULT\",true,false").unwrap();
        let decoded = decode(&text(processed.find_value("psbt")));
        assert_eq!(decoded.find_value("inputs").len(), inputs);
        let output = decoded.find_value("outputs").at(0);
        assert_eq!(output.find_value("bip32_derivs").len(), 1);
    }

    let psbt = create(&funds, &p2wpkh(&key(2)), "0.99999", 2);
    // "Even if the wrong descriptor is given".
    let other = format!("wpkh({})", wif(&key(3)));
    let processed = process(&psbt, &other, ",\"ALL\"").unwrap();
    assert!(processed.find_value("complete").is_false());
    assert_input_keys(
        &text(processed.find_value("psbt")),
        0,
        &["witness_utxo", "non_witness_utxo"],
    );

    let processed = process(&psbt, &descriptor, ",\"ALL\",true,false").unwrap();
    assert_input_keys(
        &text(processed.find_value("psbt")),
        0,
        &[
            "witness_utxo",
            "non_witness_utxo",
            "partial_signatures",
            "bip32_derivs",
        ],
    );
    assert!(!processed.exists("hex"));
    // The signature is there and valid, but the input is not final.
    let finalized = call(
        "finalizepsbt",
        &format!("[{}]", json(processed.find_value("psbt"))),
    );
    assert!(finalized.unwrap().find_value("complete").is_true());

    let processed = process(&psbt, &descriptor, ",\"ALL\",false,true").unwrap();
    assert_input_keys(
        &text(processed.find_value("psbt")),
        0,
        &["witness_utxo", "non_witness_utxo", "final_scriptwitness"],
    );
    assert!(processed.find_value("complete").is_true());
    let hex = text(processed.find_value("hex"));
    let transaction = decode_hex_tx(&hex, false, true).unwrap();
    assert_eq!(transaction.inputs[0].witness.len(), 2);

    // Without keys that Core has to hide, the defaults finalize and say where keys are from.
    assert_eq!(
        text(process(&psbt, &descriptor, "").unwrap().find_value("hex")),
        hex
    );

    for (sighash, expected) in [
        ("\"all\"", "'all' is not a valid sighash parameter."),
        ("\"\"", "'' is not a valid sighash parameter."),
    ] {
        assert_eq!(
            refusal(process(&psbt, &descriptor, &format!(",{sighash}")).unwrap_err()),
            (RpcErrorCode::InvalidParameter, expected.to_owned())
        );
    }
    assert_eq!(
        refusal(process(&psbt, "a", "").unwrap_err()),
        (
            RpcErrorCode::InvalidAddressOrKey,
            "'a' is not a valid descriptor function".to_owned()
        )
    );
}

/// `test_sighash_mismatch` without a wallet.
#[test]
fn sighash_mismatch() {
    let owner = key(1);
    let funds = funding(0, &[(100_000_000, p2wpkh(&owner))]);
    let node = node(&[], &[&funds], false);
    let psbt = {
        let psbt = create(&funds, &p2wpkh(&key(2)), "0.99999", 2);
        let mut psbt = decode_base64_psbt(&psbt).unwrap();
        psbt.inputs[0].sighash_type = Some(0x81);
        psbt.to_base64().unwrap()
    };
    let process = |sighash: &str| {
        let params = format!("[\"{psbt}\",[\"wpkh({})\"],\"{sighash}\"]", wif(&owner));
        call_on(&node, "descriptorprocesspsbt", &params)
    };
    for sighash in [
        "DEFAULT",
        "ALL",
        "SINGLE",
        "NONE",
        "NONE|ANYONECANPAY",
        "SINGLE|ANYONECANPAY",
    ] {
        assert_eq!(
            refusal(process(sighash).unwrap_err()),
            (
                RpcErrorCode::DeserializationError,
                "Specified sighash value does not match value stored in PSBT".to_owned()
            ),
            "{sighash}"
        );
    }
    assert!(
        process("ALL|ANYONECANPAY")
            .unwrap()
            .find_value("complete")
            .is_true()
    );
}

/// `test_psbt_with_invalid_signature`: a final witness that is wrong is not complete, and nothing is extracted.
#[test]
fn invalid_final_signature() {
    let owner = key(1);
    let descriptor = format!("[\"tr({})\"]", wif(&owner));
    let script = {
        let derived = call("getdescriptorinfo", &format!("[\"tr({})\"]", wif(&owner))).unwrap();
        let checked = text(derived.find_value("descriptor"));
        let address = call("deriveaddresses", &quoted(&checked)).unwrap();
        rbw_keys::key_io::decode_destination(text(address.at(0)), &REGTEST)
            .map(|destination| script_for_destination(&destination))
            .expect("an address")
    };
    let mut funds = funding(0, &[(100_000_000, p2wpkh(&owner))]);
    funds.outputs[0].script_pub_key = script;
    let node = node(&[&funds], &[], false);
    let psbt = create(&funds, &p2wpkh(&key(2)), "0.5", 2);
    let process = |psbt: &str| {
        let params = format!("[\"{psbt}\",{descriptor},\"DEFAULT\",true,true]");
        call_on(&node, "descriptorprocesspsbt", &params).unwrap()
    };
    let signed = process(&psbt);
    assert!(signed.find_value("complete").is_true());
    assert!(signed.exists("hex"));

    let mut flawed = decode_base64_psbt(&text(signed.find_value("psbt"))).unwrap();
    let witness = &mut flawed.inputs[0].final_script_witness;
    assert_eq!(witness.len(), 1);
    witness[0][10] ^= 1;
    let processed = process(&flawed.to_base64().unwrap());
    assert!(processed.find_value("complete").is_false());
    assert!(!processed.exists("hex"));
}

/// A range in an object, and the private keys of the positions.
#[test]
fn descriptor_objects() {
    const XPRV: &str = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
    let derived = call("getdescriptorinfo", &format!("[\"wpkh({XPRV}/7)\"]")).unwrap();
    let address_7 = call(
        "deriveaddresses",
        &quoted(&text(derived.find_value("descriptor"))),
    )
    .unwrap();
    let owner =
        rbw_keys::key_io::decode_destination(text(address_7.at(0)), &REGTEST).expect("an address");
    let funds = funding(0, &[(100_000, owner)]);
    let node = node(&[&funds], &[], false);
    let psbt = create(&funds, &p2wpkh(&key(2)), "0.0009", 2);
    for (range, complete) in [("7", true), ("[7,7]", true), ("6", false), ("[8,9]", false)] {
        let params = format!(r#"["{psbt}",[{{"desc":"wpkh({XPRV}/*)","range":{range}}}]]"#);
        let result = call_on(&node, "descriptorprocesspsbt", &params).unwrap();
        assert_eq!(
            result.find_value("complete"),
            &Value::bool(complete),
            "{range}"
        );
        assert_eq!(result.exists("hex"), complete);
    }
}

// ---- Limits ---------------------------------------------------------------------------------------------------------------

#[test]
fn arguments_of_the_wrong_kind() {
    for (method, params) in [
        ("decodepsbt", "[1]"),
        ("analyzepsbt", "[[]]"),
        ("combinepsbt", "[\"a\"]"),
        ("joinpsbts", "[{}]"),
        ("combinepsbt", "[[1]]"),
        ("finalizepsbt", "[null]"),
        ("converttopsbt", "[7]"),
    ] {
        assert!(call(method, params).is_err(), "{method}");
    }
    for method in ["combinepsbt", "joinpsbts"] {
        assert_eq!(
            refused(method, "[[\"cHNidP8=\",\"cHNidP8=\"]]").0,
            RpcErrorCode::DeserializationError
        );
    }
}
