//! `signrawtransactionwithkey` and `combinerawtransaction` over a chain in a list: the cases of
//! `core:test/functional/rpc_signrawtransactionwithkey.py`, the transactions of
//! `core:test/functional/rpc_createmultisig.py`, and what they leave out.
//!
//! A transaction that the method calls complete has been verified by it: all of its inputs, with the standard flags. What
//! `combinerawtransaction` makes is given to the other method with no keys, for the same reason. Not here, as no node
//! takes part: `testmempoolaccept` and `sendrawtransaction`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};

use common::List;
use rbw_chainlink::{
    BlockFilter, BlockHash, ChainSource, Coin, Header, Mempool, OutPoint, QueryError, RawBlock,
    RawTransaction,
};
use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_json::Value;
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::key_io::{encode_destination, encode_secret};
use rbw_keys::opcode::OP_CHECKSIG;
use rbw_keys::params::REGTEST;
use rbw_keys::transaction::{decode_hex_tx, encode_hex_tx};
use rbw_keys::{Key, Script, Transaction, TxIn, TxOut};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_util::Util;
use rbw_worker::{Call, Handler};

const CORE_INPUTS: &str = r#"[
    {"txid":"9b907ef1e3c26fc71fe4a4b3580bc75264112f95050014157059c736f0202e71","vout":0,
     "scriptPubKey":"76a91460baa0f494b38ce3c940dea67f3804dc52d1fb9488ac"},
    {"txid":"83a4f6a6b73660e13ee6cb3c6063fa3759c50c9b7521d0536022961898f4fb02","vout":0,
     "scriptPubKey":"76a914669b857c03a5ed269d5d85a1ffac9ed5d663072788ac"}]"#;
const CORE_OUTPUTS: &str = r#"{"mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB":0.1}"#;

fn call_on<C: ChainSource>(util: &Util<C>, method: &str, params: &str) -> Result<Value, RpcError> {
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

/// A node, its blocks made of these transactions and its mempool of those.
fn node(blocks: &[&Transaction], mempool: &[&Transaction]) -> Util<List> {
    let mut list = List::default();
    for (nonce, transaction) in (0..).zip(blocks) {
        list.connect(nonce, &[raw(transaction)]);
    }
    for transaction in mempool {
        let raw = raw(transaction);
        list.transactions.insert(*raw.txid(), raw);
    }
    Util::new(&REGTEST, list, false)
}

/// The node after the outputs of the transaction have been spent in a block.
fn node_that_spent(transaction: &Transaction) -> Util<List> {
    let mut list = List::default();
    let raw = raw(transaction);
    list.connect(0, std::slice::from_ref(&raw));
    list.spend(raw.txid());
    Util::new(&REGTEST, list, false)
}

fn raw(transaction: &Transaction) -> RawTransaction {
    let txid = rbw_chainlink::Txid::from_bytes(transaction.txid().0);
    RawTransaction::checked(transaction.to_bytes(), &txid).unwrap()
}

/// A transaction with these outputs.
fn funding(outputs: &[(i64, &Script)]) -> Transaction {
    Transaction {
        inputs: vec![TxIn::default()],
        outputs: outputs
            .iter()
            .map(|(value, script)| TxOut {
                value: *value,
                script_pub_key: (*script).clone(),
            })
            .collect(),
        ..Transaction::default()
    }
}

fn key(byte: u8) -> Key {
    Key::from_slice(&[byte; 32], true).unwrap()
}

fn wif(key: &Key) -> String {
    encode_secret(key, &REGTEST).expose().to_owned()
}

/// A JSON array of strings.
fn strings<T: AsRef<str>>(texts: &[T]) -> String {
    let quoted: Vec<String> = texts
        .iter()
        .map(|text| format!("\"{}\"", text.as_ref()))
        .collect();
    format!("[{}]", quoted.join(","))
}

fn wifs(keys: &[Key]) -> String {
    strings(&keys.iter().map(wif).collect::<Vec<_>>())
}

fn script_hex(script: &Script) -> String {
    hex_str(script.as_bytes())
}

fn p2pkh(key: &Key) -> Script {
    script_for_destination(&Destination::pub_key_hash(&key.pub_key()))
}

fn p2wpkh(key: &Key) -> Script {
    script_for_destination(&Destination::witness_v0_key_hash(&key.pub_key()))
}

fn p2pk(key: &Key) -> Script {
    Script::new().data(key.pub_key().as_bytes()).op(OP_CHECKSIG)
}

fn p2sh(script: &Script) -> Script {
    script_for_destination(&Destination::script_hash(script))
}

fn p2wsh(script: &Script) -> Script {
    script_for_destination(&Destination::witness_v0_script_hash(script))
}

/// The hex of a transaction that spends this output of the other.
fn spending(of: &Transaction, vout: u32) -> String {
    let transaction = Transaction {
        inputs: vec![TxIn {
            prevout: rbw_keys::OutPoint {
                txid: of.txid(),
                index: vout,
            },
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 1000,
            script_pub_key: p2wpkh(&key(0x77)),
        }],
        ..Transaction::default()
    };
    encode_hex_tx(&transaction)
}

fn sign<C: ChainSource>(
    util: &Util<C>,
    hex: &str,
    keys: &str,
    prevtxs: &str,
) -> Result<Value, RpcError> {
    let params = format!(r#"["{hex}",{keys},{prevtxs}]"#);
    call_on(util, "signrawtransactionwithkey", &params)
}

fn hex_of(result: &Value) -> String {
    result.find_value("hex").get_str().unwrap().to_owned()
}

/// `assert_signing_completed_successfully`.
fn signed<C: ChainSource>(util: &Util<C>, hex: &str, keys: &str, prevtxs: &str) -> String {
    let result = sign(util, hex, keys, prevtxs).unwrap();
    assert!(
        result.find_value("complete").is_true(),
        "{:?}",
        result.find_value("errors")
    );
    assert!(!result.exists("errors"));
    hex_of(&result)
}

fn incomplete<C: ChainSource>(
    util: &Util<C>,
    hex: &str,
    keys: &str,
    prevtxs: &str,
) -> (String, Vec<String>) {
    let result = sign(util, hex, keys, prevtxs).unwrap();
    assert!(result.find_value("complete").is_false());
    let errors = result.find_value("errors").values();
    let errors = errors
        .iter()
        .map(|error| error.find_value("error").get_str().unwrap().to_owned())
        .collect();
    (hex_of(&result), errors)
}

fn refused(result: Result<Value, RpcError>, code: RpcErrorCode, message: &str) {
    assert_eq!(result, Err(RpcError::new(code, message)));
}

fn create(util: &Util<List>, params: &str) -> String {
    let result = call_on(util, "createrawtransaction", params).unwrap();
    result.get_str().unwrap().to_owned()
}

/// `successful_signing_test` (`core:test/functional/rpc_signrawtransactionwithkey.py:57-68`).
#[test]
fn core_successful_signing() {
    let util = node(&[], &[]);
    let hex = create(&util, &format!("[{CORE_INPUTS},{CORE_OUTPUTS}]"));
    let keys = r#"["cUeKHd5orzT3mz8P9pxyREHfsWtVfgsfDjiZZBcjUBAaGk1BTj7N",
        "cVKpPfVKSJxKqVpE9awvXNWuLHCa5j5tiE7K6zbUSptFpTEtiFrA"]"#;
    let once = signed(&util, &hex, keys, CORE_INPUTS);
    // Again, and with no keys: the signatures are there.
    assert_eq!(signed(&util, &hex, keys, CORE_INPUTS), once);
    assert_eq!(signed(&util, &once, "[]", CORE_INPUTS), once);
    // One of the keys alone.
    let one = r#"["cUeKHd5orzT3mz8P9pxyREHfsWtVfgsfDjiZZBcjUBAaGk1BTj7N"]"#;
    let (half, errors) = incomplete(&util, &hex, one, CORE_INPUTS);
    assert_eq!(
        errors,
        ["Unable to sign input, invalid stack size (possibly missing key)"]
    );
    let other = r#"["cVKpPfVKSJxKqVpE9awvXNWuLHCa5j5tiE7K6zbUSptFpTEtiFrA"]"#;
    assert_eq!(signed(&util, &half, other, CORE_INPUTS), once);
}

/// `witness_script_test` (`core:test/functional/rpc_signrawtransactionwithkey.py:70-92`): what `scantxoutset` gives is an
/// input and a previous output as it is.
#[test]
fn core_witness_script() {
    let key = key(3);
    let params = format!(
        r#"[1,["{}"],"p2sh-segwit"]"#,
        hex_str(key.pub_key().as_bytes())
    );
    let created = call_on(&node(&[], &[]), "createmultisig", &params).unwrap();
    let script = created.find_value("redeemScript").get_str().unwrap();
    let script = Script::from(try_parse_hex(script).unwrap());
    let script_pub_key = p2sh(&p2wsh(&script));
    let address = encode_destination(&Destination::script_hash(&p2wsh(&script)), &REGTEST);
    assert_eq!(created.find_value("address").get_str().unwrap(), address);
    let funding = funding(&[(4_999_900_000, &script_pub_key)]);
    let util = node(&[&funding], &[]);
    let unspent = format!(
        r#"[{{"txid":"{}","vout":0,"scriptPubKey":"{}","amount":49.99900000,"coinbase":false,"height":150,"confirmations":1,"witnessScript":"{}","redeemScript":"{}"}}]"#,
        funding.txid(),
        script_hex(&script_pub_key),
        script_hex(&script),
        script_hex(&p2wsh(&script)),
    );
    let hex = create(&util, &format!(r#"[{unspent},{CORE_OUTPUTS}]"#));
    signed(&util, &hex, &wifs(&[key]), &unspent);
}

/// `verify_txn_with_witness_script` (`core:test/functional/rpc_signrawtransactionwithkey.py:107-125`).
#[test]
fn core_key_scripts_as_witness_scripts() {
    let key = key(4);
    for script in [p2pkh(&key), p2pk(&key)] {
        let redeem = p2wsh(&script);
        let funding = funding(&[(1_000_000_000, &p2sh(&redeem))]);
        let util = node(&[&funding], &[]);
        let prevtx = |redeem: &str, amount: &str| {
            format!(
                r#"[{{"txid":"{}","vout":0,"scriptPubKey":"{}",{redeem}"witnessScript":"{}"{amount}}}]"#,
                funding.txid(),
                script_hex(&p2sh(&p2wsh(&script))),
                script_hex(&script)
            )
        };
        let hex = spending(&funding, 0);
        let keys = wifs(std::slice::from_ref(&key));
        let redeem = format!(r#""redeemScript":"{}","#, script_hex(&redeem));
        let amount = r#","amount":10"#;
        let once = signed(&util, &hex, &keys, &prevtx(&redeem, amount));
        assert_eq!(signed(&util, &hex, &keys, &prevtx("", amount)), once);
        // An amount that is not the output's is signed, and the transaction is not valid.
        let wrong = signed(&util, &hex, &keys, &prevtx(&redeem, r#","amount":9"#));
        let (_, errors) = incomplete(&util, &wrong, "[]", &prevtx(&redeem, amount));
        assert_eq!(errors.len(), 1);
        // The chain's amount is not used when a previous output is given without one.
        refused(
            sign(&util, &hex, &keys, &prevtx(&redeem, "")),
            RpcErrorCode::TypeError,
            &format!(
                "Missing amount for CTxOut(nValue=21000000.00000000, scriptPubKey={})",
                &script_hex(&p2sh(&p2wsh(&script)))[..30]
            ),
        );
    }
}

/// `keyless_signing_test` (`core:test/functional/rpc_signrawtransactionwithkey.py:94-105`).
#[test]
fn core_keyless_signing() {
    let anchor = Script::from(vec![0x51, 0x02, 0x4e, 0x73]);
    let funding = funding(&[(4_999_900_000, &anchor)]);
    let hex = spending(&funding, 0);
    assert_eq!(signed(&node(&[&funding], &[]), &hex, "[]", "[]"), hex);
}

/// `invalid_sighashtype_test` and `invalid_private_key_and_tx`
/// (`core:test/functional/rpc_signrawtransactionwithkey.py:127-140`).
#[test]
fn core_invalid_arguments() {
    let util = node(&[], &[]);
    let hex = create(&util, &format!("[{CORE_INPUTS},{CORE_OUTPUTS}]"));
    let keys = wifs(&[key(1)]);
    let params = format!(r#"{{"hexstring":"{hex}","privkeys":{keys},"sighashtype":"all"}}"#);
    refused(
        call_on(&util, "signrawtransactionwithkey", &params),
        RpcErrorCode::InvalidParameter,
        "'all' is not a valid sighash parameter.",
    );
    refused(
        sign(&util, &hex, r#"["123"]"#, "null"),
        RpcErrorCode::InvalidAddressOrKey,
        "Invalid private key",
    );
    refused(
        sign(&util, &format!("{hex}00"), &keys, "null"),
        RpcErrorCode::DeserializationError,
        "TX decode failed. Make sure the tx has at least one input.",
    );
    // Ours: a key of another chain, and one that is no text.
    let main = encode_secret(&key(1), &rbw_keys::params::MAIN);
    refused(
        sign(&util, &hex, &strings(&[main.expose()]), "null"),
        RpcErrorCode::InvalidAddressOrKey,
        "Invalid private key",
    );
    refused(
        sign(&util, &hex, "[1]", "null"),
        RpcErrorCode::TypeError,
        "JSON value of type number is not of expected type string",
    );
}

/// An input whose output nobody knows.
#[test]
fn errors_of_inputs() {
    let unknown = funding(&[(1, &p2wpkh(&key(1)))]);
    let hex = spending(&unknown, 7);
    let result = sign(&node(&[], &[]), &hex, "[]", "[]").unwrap();
    let expected = format!(
        r#"{{"hex":"{hex}","complete":false,"errors":[{{"txid":"{}","vout":7,"witness":[],"scriptSig":"","sequence":4294967295,"error":"Input not found or already spent"}}]}}"#,
        unknown.txid()
    );
    assert_eq!(result.write(), expected.into_bytes());

    // What is in such an input stays and is shown. In one whose output is known, it goes when it does not help.
    let known = funding(&[(1, &p2pk(&key(1)))]);
    let util = node(&[&known], &[]);
    for (hex, witness, script_sig) in [
        (spending(&unknown, 0), r#"["","ab"]"#, "00"),
        (spending(&known, 0), "[]", ""),
    ] {
        let mut transaction = decode_hex_tx(&hex, false, true).unwrap();
        transaction.inputs[0].script_sig = Script::new().int(0);
        transaction.inputs[0].witness = vec![vec![], vec![0xab]];
        let result = sign(&util, &encode_hex_tx(&transaction), "[]", "[]").unwrap();
        let errors = result.find_value("errors");
        assert_eq!(errors.len(), 1);
        let error = errors.at(0);
        assert_eq!(error.find_value("witness").write(), witness.as_bytes());
        let shown = error.find_value("scriptSig").get_str().unwrap();
        assert_eq!(shown, script_sig);
    }
}

/// `ParsePrevouts` (`core:src/rpc/rawtransaction_util.cpp:204-323`).
#[test]
fn previous_outputs() {
    let key = key(5);
    let funding = funding(&[(1000, &p2pkh(&key)), (2000, &p2wpkh(&key))]);
    let util = node(&[&funding], &[]);
    let hex = spending(&funding, 0);
    let keys = wifs(std::slice::from_ref(&key));
    let with = |prevtxs: &str| sign(&util, &hex, &keys, prevtxs);
    let txid = funding.txid().to_string();
    let script = script_hex(&p2pkh(&key));
    let invalid = RpcErrorCode::DeserializationError;
    let parameter = RpcErrorCode::InvalidParameter;
    let wrong_type = RpcErrorCode::TypeError;
    let mismatch = format!(
        "Previous output scriptPubKey mismatch:\nOP_DUP OP_HASH160 {} OP_EQUALVERIFY OP_CHECKSIG\nvs:\n0 -1 17 OP_RETURN [error]",
        hex_str(&key.pub_key().id().0)
    );
    for (prevtx, code, message) in [
        (
            String::from("1"),
            invalid,
            "expected object with {\"txid'\",\"vout\",\"scriptPubKey\"}",
        ),
        (String::from("{}"), wrong_type, "Missing scriptPubKey"),
        (r#"{"scriptPubKey":""}"#.into(), wrong_type, "Missing txid"),
        (
            format!(r#"{{"scriptPubKey":"","txid":"{txid}"}}"#),
            wrong_type,
            "Missing vout",
        ),
        (
            format!(r#"{{"scriptPubKey":"","txid":"{txid}","vout":"0"}}"#),
            wrong_type,
            "JSON value of type string for field vout is not of expected type number",
        ),
        (
            format!(r#"{{"scriptPubKey":"","txid":"{txid}","vout":-1}}"#),
            invalid,
            "vout cannot be negative",
        ),
        (
            format!(r#"{{"scriptPubKey":"","txid":"{txid}","vout":4294967295}}"#),
            RpcErrorCode::MiscError,
            "JSON integer out of range",
        ),
        (
            r#"{"scriptPubKey":"","txid":"00","vout":0}"#.into(),
            parameter,
            "txid must be of length 64 (not 2, for '00')",
        ),
        (
            format!(r#"{{"scriptPubKey":"0x","txid":"{txid}","vout":0}}"#),
            parameter,
            "scriptPubKey must be hexadecimal string (not '0x')",
        ),
        (
            format!(r#"{{"scriptPubKey":"004f01116a4b","txid":"{txid}","vout":0}}"#),
            invalid,
            &mismatch,
        ),
        (
            format!(r#"{{"scriptPubKey":"{script}","txid":"{txid}","vout":0,"amount":"x"}}"#),
            wrong_type,
            "Invalid amount",
        ),
        (
            format!(r#"{{"scriptPubKey":"{script}","txid":"{txid}","vout":0,"amount":-1}}"#),
            wrong_type,
            "Amount out of range",
        ),
        (
            format!(
                r#"{{"scriptPubKey":"{}","txid":"{txid}","vout":9,"redeemScript":1}}"#,
                script_hex(&p2sh(&p2pkh(&key)))
            ),
            wrong_type,
            "JSON value of type number for field redeemScript is not of expected type string",
        ),
        (
            format!(
                r#"{{"scriptPubKey":"{}","txid":"{txid}","vout":9,"witnessScript":"0"}}"#,
                script_hex(&p2wsh(&p2pkh(&key)))
            ),
            parameter,
            "witnessScript must be hexadecimal string (not '0')",
        ),
    ] {
        refused(with(&format!("[{prevtx}]")), code, message);
    }

    // The output of the chain, again; another that the chain does not have is added, and this one's amount is the
    // caller's.
    let same = format!(r#"[{{"scriptPubKey":"{script}","txid":"{txid}","vout":0}}]"#);
    signed(&util, &hex, &keys, &same);
    let missing = spending(&funding, 2);
    let (_, errors) = incomplete(&util, &missing, &keys, "null");
    assert_eq!(errors, ["Input not found or already spent"]);
    let added = same.replace("\"vout\":0", "\"vout\":2");
    signed(&util, &missing, &keys, &added);
    let witness = spending(&funding, 1);
    signed(&util, &witness, &keys, "[]");
}

/// Each hash type, in the signature's last byte.
#[test]
fn hash_types() {
    let key = key(6);
    let funding = funding(&[(1000, &p2wpkh(&key))]);
    let util = node(&[&funding], &[]);
    let hex = spending(&funding, 0);
    let keys = wifs(std::slice::from_ref(&key));
    for (name, byte) in [
        ("DEFAULT", 1),
        ("ALL", 1),
        ("ALL|ANYONECANPAY", 0x81),
        ("NONE", 2),
        ("NONE|ANYONECANPAY", 0x82),
        ("SINGLE", 3),
        ("SINGLE|ANYONECANPAY", 0x83),
    ] {
        let params = format!(r#"["{hex}",{keys},null,"{name}"]"#);
        let result = call_on(&util, "signrawtransactionwithkey", &params).unwrap();
        assert!(result.find_value("complete").is_true(), "{name}");
        let transaction = decode_hex_tx(&hex_of(&result), false, true).unwrap();
        assert_eq!(transaction.inputs[0].witness[0].last(), Some(&byte));
    }
}

/// `FindCoins` (`core:src/node/coin.cpp:12-26`): the chain's unspent outputs and the mempool's, also those that the mempool
/// spends.
#[test]
fn where_outputs_are() {
    let key = key(7);
    let keys = wifs(std::slice::from_ref(&key));
    let parent = funding(&[(1000, &p2wpkh(&key)), (2000, &p2pkh(&key))]);
    let hex = spending(&parent, 0);
    // In a block, and unspent.
    let util = node(&[&parent], &[]);
    let expected = signed(&util, &hex, &keys, "[]");
    assert_eq!(util.chain().take_asked(), ["coins"]);
    // In the mempool, where a transaction spends it.
    let child = decode_hex_tx(&expected, false, true).unwrap();
    let util = node(&[], &[&parent, &child]);
    assert_eq!(signed(&util, &hex, &keys, "[]"), expected);
    assert_eq!(
        util.chain().take_asked(),
        ["coins", "transaction_block", "raw_transaction"]
    );
    // In a block, and the mempool spends it.
    let util = node(&[&parent], &[&child]);
    assert_eq!(signed(&util, &hex, &keys, "[]"), expected);
    // Spent in a block.
    let util = node_that_spent(&parent);
    let (_, errors) = incomplete(&util, &hex, &keys, "[]");
    assert_eq!(errors, ["Input not found or already spent"]);
    assert_eq!(
        util.chain().take_asked(),
        ["coins", "transaction_block", "coins"]
    );
    // An output that the transaction in the mempool does not have.
    let util = node(&[], &[&parent]);
    let (_, errors) = incomplete(&util, &spending(&parent, 2), &keys, "[]");
    assert_eq!(errors, ["Input not found or already spent"]);
    // Two outputs of one transaction are one question.
    let mut both = decode_hex_tx(&hex, false, true).unwrap();
    let mut second = both.inputs[0].clone();
    second.prevout.index = 1;
    both.inputs.push(second);
    let util = node(&[], &[&parent]);
    signed(&util, &encode_hex_tx(&both), &keys, "[]");
    assert_eq!(
        util.chain().take_asked(),
        ["coins", "transaction_block", "raw_transaction"]
    );
    // The node does not answer.
    let util = node(&[&parent], &[]);
    *util.chain().fails.lock().unwrap() = Some(QueryError::Interrupted);
    assert!(sign(&util, &hex, &keys, "[]").is_err());
    assert!(
        call_on(
            &util,
            "combinerawtransaction",
            &format!(r#"[["{hex}","{hex}"]]"#)
        )
        .is_err()
    );
}

/// The list, whose block comes when it has been asked for its unspent outputs once.
struct Late {
    list: List,
    asked: AtomicBool,
}

impl ChainSource for Late {
    fn best_hash(&self) -> Result<BlockHash, QueryError> {
        self.list.best_hash()
    }
    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, QueryError> {
        self.list.hash_at(height)
    }
    fn header(&self, hash: &BlockHash) -> Result<Option<Header>, QueryError> {
        self.list.header(hash)
    }
    fn raw_block(&self, hash: &BlockHash) -> Result<RawBlock, QueryError> {
        self.list.raw_block(hash)
    }
    fn coins(
        &self,
        outputs: &[OutPoint],
        include_mempool: bool,
    ) -> Result<Vec<Option<Coin>>, QueryError> {
        if !self.asked.swap(true, Ordering::AcqRel) {
            return Ok(vec![None; outputs.len()]);
        }
        self.list.coins(outputs, include_mempool)
    }
    fn raw_transaction(
        &self,
        txid: &rbw_chainlink::Txid,
    ) -> Result<Option<RawTransaction>, QueryError> {
        self.list.raw_transaction(txid)
    }
    fn transaction_block(
        &self,
        txid: &rbw_chainlink::Txid,
    ) -> Result<Option<BlockHash>, QueryError> {
        self.list.transaction_block(txid)
    }
    fn mempool(&self) -> Result<Option<Mempool>, QueryError> {
        self.list.mempool()
    }
    fn transactions(
        &self,
        txids: &[rbw_chainlink::Txid],
    ) -> Result<Vec<Option<RawTransaction>>, QueryError> {
        self.list.transactions(txids)
    }
    fn has_filters(&self) -> Result<bool, QueryError> {
        self.list.has_filters()
    }
    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError> {
        self.list.filters(first, count)
    }
}

/// A block that comes between the questions hides nothing.
#[test]
fn a_block_in_between() {
    let key = key(8);
    let parent = funding(&[(1000, &p2wpkh(&key))]);
    let mut list = List::default();
    list.connect(0, &[raw(&parent)]);
    let late = Late {
        list,
        asked: AtomicBool::new(false),
    };
    let util = Util::new(&REGTEST, late, false);
    signed(&util, &spending(&parent, 0), &wifs(&[key]), "[]");
}

/// `do_multisig` (`core:test/functional/rpc_createmultisig.py:91-188`) with its transactions. The preconditions of
/// `combinerawtransaction` are looked at each time, where Core does it once.
fn do_multisig(keys: &[Key], required: usize, output_type: &str) {
    let pub_keys: Vec<String> = keys
        .iter()
        .map(|key| hex_str(key.pub_key().as_bytes()))
        .collect();
    let params = format!(r#"[{required},{},"{output_type}"]"#, strings(&pub_keys));
    let created = call_on(&node(&[], &[]), "createmultisig", &params).unwrap();
    assert!(!created.exists("warnings"));
    let redeem = created.find_value("redeemScript").get_str().unwrap();
    let script = Script::from(try_parse_hex(redeem).unwrap());
    let script_pub_key = match output_type {
        "legacy" => p2sh(&script),
        "p2sh-segwit" => p2sh(&p2wsh(&script)),
        _ => p2wsh(&script),
    };
    let other = p2wpkh(&key(0x66));
    let funding = funding(&[(1, &other), (4000, &script_pub_key), (1, &other)]);
    let util = node(&[&funding], &[]);
    let (txid, spk) = (funding.txid(), script_hex(&script_pub_key));
    let prevtx = |scripts: &str| {
        format!(
            r#"[{{"txid":"{txid}","vout":1,"scriptPubKey":"{spk}"{scripts},"amount":0.00004000}}]"#
        )
    };
    let redeem_script = format!(r#","redeemScript":"{redeem}""#);
    let witness_script = format!(r#","witnessScript":"{redeem}""#);
    let address = |byte| {
        let destination = Destination::witness_v0_key_hash(&key(byte).pub_key());
        encode_destination(&destination, &REGTEST)
    };
    let out_address = address(0x21);
    let make = |input: &str, address: &str, amount: &str, more: &str| {
        let params = format!(
            r#"{{"inputs":[{{"txid":"{txid}",{input}}}],"outputs":[{{"{address}":{amount}}}]{more}}}"#
        );
        create(&util, &params)
    };
    let hex = make("\"vout\":1", &out_address, "0.00002", "");

    let some = wifs(&keys[..required - 1]);
    let invalid = |scripts: &str, message: &str| {
        let result = sign(&util, &hex, &some, &prevtx(scripts));
        refused(result, RpcErrorCode::InvalidParameter, message);
    };
    let return_script = r#","redeemScript":"6a""#;
    invalid("", "Missing redeemScript/witnessScript");
    for scripts in [
        witness_script.clone(),
        format!("{witness_script}{redeem_script}"),
    ] {
        sign(&util, &hex, &some, &prevtx(&scripts)).unwrap();
    }
    invalid(
        &format!("{witness_script}{return_script}"),
        "redeemScript does not correspond to witnessScript",
    );
    let no_match = "redeemScript/witnessScript does not match scriptPubKey";
    invalid(return_script, no_match);
    invalid(r#","witnessScript":"6a""#, no_match);

    let prevtx = prevtx(&redeem_script);
    let (second, errors) = incomplete(&util, &hex, &some, &prevtx);
    assert_eq!(errors.len(), 1);
    let last = wifs(&keys[keys.len() - 1..]);
    let (third, _) = incomplete(&util, &hex, &last, &prevtx);
    let combine = |util: &Util<List>, texts: &[&str]| {
        let params = format!("[{}]", strings(texts));
        call_on(util, "combinerawtransaction", &params)
    };

    for (texts, code, message) in [
        (
            vec![second.clone(), format!("{third}00")],
            RpcErrorCode::DeserializationError,
            "TX decode failed for tx 1. Make sure the tx has at least one input.",
        ),
        (
            vec![],
            RpcErrorCode::DeserializationError,
            "Missing transactions. At least two transactions required.",
        ),
        (
            vec![second.clone()],
            RpcErrorCode::DeserializationError,
            "Missing transactions. At least two transactions required.",
        ),
    ] {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        refused(combine(&util, &texts), code, message);
    }
    for unrelated in [
        make("\"vout\":1", &out_address, "0.00004", ""),
        make("\"vout\":1", &out_address, "0.00002", ",\"version\":1"),
        make("\"vout\":1", &out_address, "0.00002", ",\"locktime\":1"),
        make("\"vout\":1", &address(0x22), "0.00002", ""),
        make("\"vout\":1,\"sequence\":1", &out_address, "0.00002", ""),
        make("\"vout\":2", &out_address, "0.00002", ""),
    ] {
        refused(
            combine(&util, &[&second, &unrelated]),
            RpcErrorCode::InvalidParameter,
            "Transaction number 2 not compatible with first transaction",
        );
    }
    let twice = combine(&util, &[&second, &second]).unwrap();
    assert_eq!(twice.get_str().unwrap(), second);

    let combined = combine(&util, &[&second, &third]).unwrap();
    let combined = combined.get_str().unwrap();
    assert_eq!(signed(&util, combined, "[]", "[]"), combined);
    let other_order = combine(&util, &[&third, &hex, &second]).unwrap();
    assert_eq!(other_order.get_str().unwrap(), combined);
    // All of the keys at once give the first that are enough, where these gave the first and the last.
    let all = signed(&util, &hex, &wifs(keys), &prevtx);
    assert_eq!(all == combined, required == keys.len());
    let same = [&keys[..required - 1], &keys[keys.len() - 1..]].concat();
    assert_eq!(signed(&util, &hex, &wifs(&same), &prevtx), combined);

    refused(
        combine(&node_that_spent(&funding), &[&second, &third]),
        RpcErrorCode::VerifyError,
        "Input not found or already spent",
    );
}

fn keys(count: u8) -> Vec<Key> {
    (1..=count).map(key).collect()
}

/// `run_test` (`core:test/functional/rpc_createmultisig.py:39-53`).
#[test]
fn core_multisigs() {
    let keys = keys(15);
    for (required, count) in [(2, 3), (3, 3), (2, 5), (3, 5), (10, 15), (15, 15)] {
        for output_type in ["bech32", "p2sh-segwit", "legacy"] {
            do_multisig(&keys[..count], required, output_type);
        }
    }
}

/// The transactions of `test_multisig_script_limit` (`core:test/functional/rpc_createmultisig.py:78-80`).
#[test]
fn core_multisigs_of_20() {
    let keys = keys(20);
    for output_type in ["p2sh-segwit", "bech32"] {
        do_multisig(&keys, 16, output_type);
    }
}

/// `combinerawtransaction` over several inputs, some of them not signed by anybody, and with texts that are none.
#[test]
fn combining() {
    let keys = keys(3);
    let scripts: Vec<Script> = keys.iter().map(p2wpkh).collect();
    let legacy = p2pkh(&keys[0]);
    let parent = funding(&[
        (1000, &scripts[0]),
        (1000, &scripts[1]),
        (1000, &scripts[2]),
        (1000, &legacy),
    ]);
    let util = node(&[&parent], &[]);
    let mut transaction = decode_hex_tx(&spending(&parent, 0), false, true).unwrap();
    for vout in 1..4 {
        let mut input = transaction.inputs[0].clone();
        input.prevout.index = vout;
        transaction.inputs.push(input);
    }
    let hex = encode_hex_tx(&transaction);
    let parts: Vec<String> = keys
        .iter()
        .map(|key| incomplete(&util, &hex, &wifs(std::slice::from_ref(key)), "[]").0)
        .collect();
    let combine = |texts: &[&String]| {
        let params = format!("[{}]", strings(texts));
        call_on(&util, "combinerawtransaction", &params)
    };
    let two = combine(&[&parts[0], &parts[1]]).unwrap();
    let two = two.get_str().unwrap().to_owned();
    let (_, errors) = incomplete(&util, &two, "[]", "[]");
    assert_eq!(errors.len(), 1);
    let all = combine(&[&parts[2], &two]).unwrap();
    let all = all.get_str().unwrap().to_owned();
    assert_eq!(signed(&util, &all, "[]", "[]"), all);
    assert_eq!(signed(&util, &hex, &wifs(&keys), "[]"), all);

    refused(
        call_on(&util, "combinerawtransaction", "[[1,2]]"),
        RpcErrorCode::TypeError,
        "JSON value of type number is not of expected type string",
    );
    refused(
        combine(&[&String::from("zz"), &hex]),
        RpcErrorCode::DeserializationError,
        "TX decode failed for tx 0. Make sure the tx has at least one input.",
    );
    // A transaction without inputs is read as one with a witness, and fails.
    let mut none = transaction.clone();
    none.inputs.clear();
    let none = encode_hex_tx(&none);
    refused(
        combine(&[&none, &none]),
        RpcErrorCode::DeserializationError,
        "TX decode failed for tx 0. Make sure the tx has at least one input.",
    );
}
