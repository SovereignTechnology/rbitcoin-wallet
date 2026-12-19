//! `scantxoutset`: Core's functional test, over a chain in a list, and what it leaves out.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::Duration;

use rbw_chainlink::{
    BlockFilter, BlockHash, ChainSource, Coin, Header, Mempool, OutPoint, QueryError, RawBlock,
    RawTransaction, Txid, merkle_root, pow_ok, sha256d,
};
use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_json::Value;
use rbw_keys::destination::script_for_destination;
use rbw_keys::key_io::decode_destination;
use rbw_keys::params::REGTEST;
use rbw_rpc_model::RpcError;
use rbw_util::Util;
use rbw_worker::{Call, Handler};

const COIN: i64 = 100_000_000;

/// The extended keys of Core's tests.
const TPRV: &str = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
const TPUB: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";

/// A chain whose blocks name each other.
#[derive(Default)]
struct Chain {
    /// The active chain, from its first block.
    active: Vec<BlockHash>,
    blocks: HashMap<BlockHash, RawBlock>,
    /// What the node says of the tip, when it is not how many blocks there are.
    height: Option<u32>,
    fetched: AtomicUsize,
    fails: Mutex<Option<QueryError>>,
    /// Each block is asked for, and then waited for.
    gate: Option<Gate>,
}

struct Gate {
    asked: Mutex<Sender<()>>,
    go: Mutex<Receiver<()>>,
}

/// An output: satoshis and script.
type Output<'a> = (i64, &'a [u8]);

fn transaction(spends: &[OutPoint], outputs: &[Output<'_>]) -> (Txid, Vec<u8>) {
    let mut raw = 2u32.to_le_bytes().to_vec();
    raw.push(u8::try_from(spends.len()).unwrap());
    for spend in spends {
        raw.extend_from_slice(spend.txid.as_bytes());
        raw.extend_from_slice(&spend.vout.to_le_bytes());
        raw.push(0);
        raw.extend_from_slice(&[0xff; 4]);
    }
    raw.push(u8::try_from(outputs.len()).unwrap());
    for (value, script) in outputs {
        raw.extend_from_slice(&value.to_le_bytes());
        let len = u16::try_from(script.len()).unwrap();
        if len < 253 {
            raw.push(u8::try_from(len).unwrap());
        } else {
            raw.push(253);
            raw.extend_from_slice(&len.to_le_bytes());
        }
        raw.extend_from_slice(script);
    }
    raw.extend_from_slice(&[0; 4]);
    (Txid::from_bytes(sha256d(&[&raw])), raw)
}

impl Chain {
    /// The first block, with a coinbase nothing can spend.
    fn new() -> Self {
        let mut chain = Self::default();
        chain.mine(&[0x51], &[]);
        chain
    }

    /// A block of a coinbase that pays 50 BTC to `script`, and of these.
    fn mine(&mut self, script: &[u8], transactions: &[&[u8]]) -> Txid {
        let nothing = OutPoint {
            txid: Txid::from_bytes([0; 32]),
            vout: u32::MAX,
        };
        let height = i64::try_from(self.active.len()).unwrap();
        // As BIP30 asks, no two coinbases are the same.
        let commitment = [&[0x6a, 8][..], &height.to_le_bytes()].concat();
        let coinbase = transaction(&[nothing], &[(50 * COIN, script), (0, &commitment)]);
        let mut txids = vec![Txid::from_bytes(sha256d(&[&coinbase.1]))];
        txids.extend(
            transactions
                .iter()
                .map(|tx| Txid::from_bytes(sha256d(&[*tx]))),
        );
        let mut raw = 4u32.to_le_bytes().to_vec();
        let parent = self.active.last().map(|hash| *hash.as_bytes());
        raw.extend_from_slice(&parent.unwrap_or_default());
        raw.extend_from_slice(&merkle_root(&txids));
        raw.extend_from_slice(&[0x33; 4]);
        raw.extend_from_slice(&0x207fffffu32.to_le_bytes());
        raw.extend_from_slice(&[0; 4]);
        let hash = loop {
            let hash = BlockHash::from_bytes(sha256d(&[&raw]));
            if pow_ok(&raw, None) {
                break hash;
            }
            let nonce = u32::from_le_bytes(raw[76..80].try_into().unwrap()).wrapping_add(1);
            raw[76..80].copy_from_slice(&nonce.to_le_bytes());
        };
        raw.push(u8::try_from(transactions.len() + 1).unwrap());
        raw.extend_from_slice(&coinbase.1);
        for transaction in transactions {
            raw.extend_from_slice(transaction);
        }
        self.active.push(hash);
        let block = RawBlock::checked(raw, &hash).unwrap();
        self.blocks.insert(hash, block);
        coinbase.0
    }
}

impl ChainSource for Chain {
    fn best_hash(&self) -> Result<BlockHash, QueryError> {
        let fails = self.fails.lock().unwrap().clone();
        fails.map_or_else(|| Ok(*self.active.last().unwrap()), Err)
    }

    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, QueryError> {
        Ok(self.active.get(usize::try_from(height).unwrap()).copied())
    }

    fn header(&self, hash: &BlockHash) -> Result<Option<Header>, QueryError> {
        let at = self.active.iter().position(|one| one == hash);
        Ok(at.map(|at| Header {
            hash: *hash,
            prev: None,
            height: self.height.or_else(|| u32::try_from(at).ok()),
            confirmations: 1,
            time: 0,
            median_time: 0,
            chain_work: [0; 32],
            tx_count: 1,
            bytes: [0; 80],
        }))
    }

    fn raw_block(&self, hash: &BlockHash) -> Result<RawBlock, QueryError> {
        self.fetched.fetch_add(1, Ordering::Relaxed);
        if let Some(Gate { asked, go }) = &self.gate {
            asked.lock().unwrap().send(()).unwrap();
            go.lock().unwrap().recv_timeout(PATIENCE).unwrap();
        }
        let block = self.blocks.get(hash).cloned();
        block.ok_or(QueryError::BlockUnknown)
    }

    fn coins(&self, _: &[OutPoint], _: bool) -> Result<Vec<Option<Coin>>, QueryError> {
        panic!("the node has no set of unspent outputs to go through")
    }

    fn raw_transaction(&self, _: &Txid) -> Result<Option<RawTransaction>, QueryError> {
        panic!("not asked")
    }

    fn transaction_block(&self, _: &Txid) -> Result<Option<BlockHash>, QueryError> {
        panic!("not asked")
    }

    fn mempool(&self) -> Result<Option<Mempool>, QueryError> {
        panic!("not asked")
    }

    fn transactions(&self, _: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError> {
        panic!("not asked")
    }

    fn has_filters(&self) -> Result<bool, QueryError> {
        panic!("not asked")
    }

    fn filters(&self, _: &BlockHash, _: u32) -> Result<Vec<BlockFilter>, QueryError> {
        panic!("not asked")
    }
}

fn call(util: &Util<Chain>, args: &str) -> Result<Value, RpcError> {
    let call = Call {
        method: b"scantxoutset".to_vec(),
        user: b"user".to_vec(),
        peer: None,
        wallet: None,
        file: None,
        params: args.into(),
    };
    let result = util.call(&call)?;
    Ok(Value::read(result).expect("a result is JSON"))
}

/// A result's text, or the code and the text of an error.
fn written(util: &Util<Chain>, args: &str) -> Result<String, (i32, String)> {
    match call(util, args) {
        Ok(value) => Ok(String::from_utf8(value.write()).unwrap()),
        Err(error) => Err((error.code.code(), String::from_utf8(error.message).unwrap())),
    }
}

fn refused(code: i32, message: &str) -> Result<String, (i32, String)> {
    Err((code, message.to_owned()))
}

/// A field of `start` with this scan object.
fn start(util: &Util<Chain>, object: &str, field: &str) -> Value {
    let result = call(util, &format!("[\"start\",[{object}]]")).unwrap();
    result.find_value(field).clone()
}

fn text(value: &Value) -> String {
    String::from_utf8(value.write()).unwrap()
}

fn script_of(address: &str) -> Vec<u8> {
    let destination = decode_destination(address, &REGTEST).unwrap();
    script_for_destination(&destination).as_bytes().to_vec()
}

fn raw(script: &[u8]) -> String {
    format!("\"raw({})\"", hex_str(script))
}

/// What `core:test/functional/rpc_scantxoutset.py:53-64` sends, in satoshis.
const SENT: &[(&str, i64)] = &[
    ("mkHV1C6JLheLoUSSZYk7x3FH5tnx9bu7yc", 800_000),
    ("mipUSRmJAj2KrjSvsPQtnP8ynUon7FhpCR", 1_600_000),
    ("n37dAGe6Mq1HGM9t4b6rFEEsDGq7Fcgfqg", 3_200_000),
    ("mqS9Rpg8nNLAzxFExsgFLCnzHBsoQ3PRM6", 6_400_000),
    ("mnTg5gVWr3rbhHaKjJv7EEEc76ZqHgSj4S", 12_800_000),
    ("mketCd6B9U9Uee1iCsppDJJBHfvi6U6ukC", 25_600_000),
    ("mj8zFzrbBcdaWXowCQ1oPZ4qioBVzLzAp7", 51_200_000),
    ("mfnKpKQEftniaoE1iXuMMePQU3PUpcNisA", 102_400_000),
    ("mou6cB1kaP1nNJM1sryW6YRwnd4shTbXYQ", 204_800_000),
    ("mtfUoUax9L4tzXARpw1oTGxWyoogp52KhJ", 409_600_000),
    ("mxp7w7j8S1Aq6L8StS2PqVvtt4HGxXEvdy", 819_200_000),
    ("mpQ8rokAhp1TAtJQR6F6TaUmjAWkAWYYBq", 1_638_400_000),
];

/// `core:test/functional/rpc_scantxoutset.py:95-124`.
const TOTALS: &[(&str, &str)] = &[
    (r#""combo(TPRV/0'/0h/0h)""#, "0.00800000"),
    (r#""combo(TPRV/0'/0'/1h)""#, "0.01600000"),
    (r#""combo(TPRV/0h/0'/1500')""#, "0.03200000"),
    (r#""combo(TPRV/0h/0h/0)""#, "0.06400000"),
    (r#""combo(TPRV/0'/0h/1)""#, "0.12800000"),
    (r#""combo(TPRV/0h/0'/1500)""#, "0.25600000"),
    (
        r#"{"desc": "combo(TPRV/0'/0h/*h)", "range": 1499}"#,
        "0.02400000",
    ),
    (
        r#"{"desc": "combo(TPRV/0'/0'/*h)", "range": 1500}"#,
        "0.05600000",
    ),
    (
        r#"{"desc": "combo(TPRV/0h/0'/*)", "range": 1499}"#,
        "0.19200000",
    ),
    (
        r#"{"desc": "combo(TPRV/0'/0h/*)", "range": 1500}"#,
        "0.44800000",
    ),
    (r#""combo(TPRV/1/1/0')""#, "0.51200000"),
    (r#""combo(TPRV/1/1/1')""#, "1.02400000"),
    (r#""combo(TPRV/1/1/1500h)""#, "2.04800000"),
    (r#""combo(TPRV/1/1/0)""#, "4.09600000"),
    (r#""combo(TPRV/1/1/1)""#, "8.19200000"),
    (r#""combo(TPRV/1/1/1500)""#, "16.38400000"),
    (r#""combo(TPUB/1/1/0)""#, "4.09600000"),
    (r#""combo([abcdef88/1/2'/3/4h]TPUB/1/1/1)""#, "8.19200000"),
    (r#""combo(TPUB/1/1/1500)""#, "16.38400000"),
    (
        r#"{"desc": "combo(TPRV/1/1/*')", "range": 1499}"#,
        "1.53600000",
    ),
    (
        r#"{"desc": "combo(TPRV/1/1/*')", "range": 1500}"#,
        "3.58400000",
    ),
    (
        r#"{"desc": "combo(TPRV/1/1/*)", "range": 1499}"#,
        "12.28800000",
    ),
    (
        r#"{"desc": "combo(TPRV/1/1/*)", "range": 1500}"#,
        "28.67200000",
    ),
    (
        r#"{"desc": "combo(TPUB/1/1/*)", "range": 1499}"#,
        "12.28800000",
    ),
    (
        r#"{"desc": "combo(TPUB/1/1/*)", "range": 1500}"#,
        "28.67200000",
    ),
    (
        r#"{"desc": "combo(TPUB/1/1/*)", "range": [1500, 1500]}"#,
        "16.38400000",
    ),
    (r#"{"desc": "pkh(TPUB/1/1/<0;1>)"}"#, "12.28800000"),
];

fn keys(object: &str) -> String {
    let object = object.replace("TPRV", TPRV).replace("TPUB", TPUB);
    if object.starts_with(['{', '"']) {
        object
    } else {
        format!("\"{object}\"")
    }
}

/// `core:test/functional/rpc_scantxoutset.py`, without the part that asks `gettxoutsetinfo`.
#[test]
fn core_scantxoutset() {
    let mut chain = Chain::new();
    for (address, value) in SENT {
        let coinbase = chain.mine(&[0x51], &[]);
        let spend = OutPoint {
            txid: coinbase,
            vout: 0,
        };
        let script = script_of(address);
        let (_, sent) = transaction(&[spend], &[(*value, &script), (COIN, &[0x52])]);
        chain.mine(&[0x53], &[&sent]);
    }
    let util = Util::new(&REGTEST, chain, false);
    for (object, total) in TOTALS {
        let found = text(&start(&util, &keys(object), "total_amount"));
        assert_eq!(&found, total, "{object}");
    }
    let descriptors = |object: &str| {
        let unspents = start(&util, &keys(object), "unspents");
        let mut all: Vec<String> = unspents
            .values()
            .iter()
            .map(|one| text(one.find_value("desc")).replace('"', ""))
            .collect();
        all.sort();
        all
    };
    assert_eq!(
        descriptors(r#"{"desc": "combo(TPRV/0h/0h/*)", "range": 1499}"#),
        [
            "pkh([0c5f9a1e/0h/0h/0]026dbd8b2315f296d36e6b6920b1579ca75569464875c7ebe869b536a7d9503c8c)#rthll0rg",
            "pkh([0c5f9a1e/0h/0h/1]033e6f25d76c00bedb3a8993c7d5739ee806397f0529b1b31dda31ef890f19a60c)#mcjajulr",
        ]
    );
    assert_eq!(
        descriptors("combo(TPRV/1/1/0)"),
        [
            "pkh([0c5f9a1e/1/1/0]03e1c5b6e650966971d7e71ef2674f80222752740fc1dfd63bbbd220d2da9bd0fb)#cxmct4w8"
        ]
    );
    assert_eq!(
        descriptors(r#"{"desc": "combo(TPUB/1/1/*)", "range": 1500}"#),
        [
            "pkh([0c5f9a1e/1/1/0]03e1c5b6e650966971d7e71ef2674f80222752740fc1dfd63bbbd220d2da9bd0fb)#cxmct4w8",
            "pkh([0c5f9a1e/1/1/1500]03832901c250025da2aebae2bfb38d5c703a57ab66ad477f9c578bfbcd78abca6f)#vchwd07g",
            "pkh([0c5f9a1e/1/1/1]030d820fc9e8211c4169be8530efbc632775d8286167afd178caaf1089b77daba7)#z2t3ypsa",
        ]
    );
    for (object, message) in [
        (
            r#"{"desc": "desc", "range": -1}"#,
            "End of range is too high",
        ),
        (
            r#"{"desc": "desc", "range": [-1, 10]}"#,
            "Range should be greater or equal than 0",
        ),
        (
            r#"{"desc": "desc", "range": [2, 1]}"#,
            "Range specified as [begin,end] must not have begin after end",
        ),
        (
            r#"{"desc": "desc", "range": [0, 1000001]}"#,
            "Range is too large",
        ),
    ] {
        let answer = written(&util, &format!("[\"start\",[{object}]]"));
        assert_eq!(answer, refused(-8, message), "{object}");
    }
    assert_eq!(written(&util, "[\"status\"]"), Ok("null".into()));
    assert_eq!(written(&util, "[\"abort\"]"), Ok("false".into()));
    assert_eq!(
        written(&util, "[\"invalid_command\"]"),
        refused(-8, "Invalid action 'invalid_command'")
    );
    assert_eq!(
        written(&util, "[\"start\"]"),
        refused(-1, "scanobjects argument is required for the start action")
    );
    // A descriptor that is refused leaves no scan behind.
    assert_eq!(written(&util, "[\"status\"]"), Ok("null".into()));
}

/// Every field, and what is an unspent output: not what a later block spends, not what the same block spends, not what
/// nothing can spend, and nothing of the first block.
#[test]
fn what_is_unspent() {
    let mut chain = Chain::new();
    let first = chain.mine(&[0x52], &[]);
    let spend_first = OutPoint {
        txid: first,
        vout: 0,
    };
    let long = vec![0x51; 10_000];
    let too_long = vec![0x51; 10_001];
    let (parent, parent_raw) = transaction(
        &[spend_first],
        &[
            (COIN, &[0x52]),
            (2 * COIN, &[0x52]),
            (3, &[0x6a]),
            (4, &too_long),
            (5, &long),
        ],
    );
    let spend_parent = OutPoint {
        txid: parent,
        vout: 1,
    };
    let (child, child_raw) = transaction(&[spend_parent], &[(6, &[0x52])]);
    let second = chain.mine(&[0x53], &[&parent_raw, &child_raw]);
    let third = chain.mine(&[0x51], &[]);
    let hash = |chain: &Chain, height: usize| chain.active[height].to_hex();
    let (tip, at_two) = (hash(&chain, 3), hash(&chain, 2));
    let util = Util::new(&REGTEST, chain, false);

    let one = |txid: Txid,
               vout: u32,
               script: &str,
               desc: &str,
               amount: &str,
               coinbase: bool,
               height: u32,
               block: &str| {
        format!(
            r#"{{"txid":"{}","vout":{vout},"scriptPubKey":"{script}","desc":"{desc}","amount":{amount},"coinbase":{coinbase},"height":{height},"blockhash":"{block}","confirmations":{}}}"#,
            txid.to_hex(),
            4 - height,
        )
    };
    // The outputs: 0 and 4 of the parent, the child's, and the two last coinbases.
    let answer = |unspents: &[String], total: &str| {
        Ok(format!(
            r#"{{"success":true,"txouts":5,"height":3,"bestblock":"{tip}","unspents":[{}],"total_amount":{total}}}"#,
            unspents.join(",")
        ))
    };
    assert_eq!(written(&util, "[\"start\",[]]"), answer(&[], "0.00000000"));
    assert_eq!(util_fetched(&util), 3);

    let descriptor = call(&util, "[\"start\",[\"raw(52)\"]]").unwrap();
    let descriptor = text(descriptor.find_value("unspents").at(0).find_value("desc"));
    let descriptor = descriptor.replace('"', "");
    assert!(descriptor.starts_with("raw(52)#"), "{descriptor}");
    let mut two = [
        (
            parent,
            one(
                parent,
                0,
                "52",
                &descriptor,
                "1.00000000",
                false,
                2,
                &at_two,
            ),
        ),
        (
            child,
            one(child, 0, "52", &descriptor, "0.00000006", false, 2, &at_two),
        ),
    ];
    // By the bytes of the txid, which its text has backwards.
    two.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let two: Vec<String> = two.into_iter().map(|(_, one)| one).collect();
    assert_eq!(
        written(&util, "[\"start\",[\"raw(52)\"]]"),
        answer(&two, "1.00000006")
    );
    // Once, however often it is asked for.
    assert_eq!(
        written(&util, "[\"start\",[\"raw(52)\",{\"desc\":\"raw(52)\"}]]"),
        answer(&two, "1.00000006")
    );
    for (script, txid, vout, coinbase, height) in
        [(0x53, second, 0, true, 2), (0x51, third, 0, true, 3)]
    {
        let unspents = start(&util, &raw(&[script]), "unspents");
        assert_eq!(unspents.len(), 1, "{script:#x}");
        let found = unspents.at(0);
        assert_eq!(
            found.find_value("txid").get_str(),
            Ok(txid.to_hex().as_str())
        );
        assert_eq!(text(found.find_value("vout")), vout.to_string());
        assert_eq!(text(found.find_value("coinbase")), coinbase.to_string());
        assert_eq!(text(found.find_value("height")), height.to_string());
        assert_eq!(text(found.find_value("amount")), "50.00000000");
    }
    for script in [&[0x6a][..], &too_long] {
        assert_eq!(start(&util, &raw(script), "unspents").len(), 0);
    }
    assert_eq!(start(&util, &raw(&long), "unspents").len(), 1);
}

fn util_fetched(util: &Util<Chain>) -> usize {
    util.chain().fetched.load(Ordering::Relaxed)
}

/// The descriptor of a script is the first that comes up for it, and knows what its own scan object said.
#[test]
fn the_first_descriptor_of_a_script() {
    const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let mut chain = Chain::new();
    let script = call_script(&format!("wpkh({KEY})"));
    chain.mine(&script, &[]);
    let util = Util::new(&REGTEST, chain, false);
    let desc = |objects: &str| {
        let unspents = start(&util, objects, "unspents");
        assert_eq!(unspents.len(), 1);
        let desc = text(unspents.at(0).find_value("desc"));
        desc.split('#').next().unwrap().trim_matches('"').to_owned()
    };
    let wpkh = format!("\"wpkh({KEY})\"");
    let by_raw = raw(&script);
    assert!(desc(&wpkh).starts_with("wpkh([") && desc(&wpkh).ends_with(&format!("{KEY})")));
    // The script alone says what its address is.
    assert!(desc(&by_raw).starts_with("addr("));
    assert_eq!(desc(&format!("{wpkh},{by_raw}")), desc(&wpkh));
    assert_eq!(desc(&format!("{by_raw},{wpkh}")), desc(&by_raw));
}

/// The script of a P2WPKH descriptor of one key.
fn call_script(descriptor: &str) -> Vec<u8> {
    let key = descriptor.trim_start_matches("wpkh(").trim_end_matches(')');
    let key = try_parse_hex(key).unwrap();
    let hash = rbw_keys::hash::hash160(&key);
    [&[0, 20][..], &hash].concat()
}

/// A miniscript is found, and said with what the scan object knows of its keys.
#[test]
fn a_miniscript() {
    const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let inner = try_parse_hex(&format!("21{KEY}ad029000b2")).unwrap();
    let script = [&[0, 32][..], &rbw_keys::hash::sha256(&inner)].concat();
    let mut chain = Chain::new();
    chain.mine(&script, &[]);
    let util = Util::new(&REGTEST, chain, false);
    let descriptor = format!("\"wsh(and_v(v:pk({KEY}),older(144)))\"");
    let unspents = start(&util, &descriptor, "unspents");
    assert_eq!(unspents.len(), 1);
    let found = text(unspents.at(0).find_value("desc"));
    let expected = format!("\"wsh(and_v(v:pk([751e76e8]{KEY}),older(144)))#");
    assert!(found.starts_with(&expected), "{found}");
}

#[test]
fn a_chain_with_its_first_block_alone() {
    let chain = Chain::new();
    let tip = chain.active[0].to_hex();
    let util = Util::new(&REGTEST, chain, false);
    assert_eq!(
        written(&util, "[\"start\",[\"raw(51)\"]]"),
        Ok(format!(
            r#"{{"success":true,"txouts":0,"height":0,"bestblock":"{tip}","unspents":[],"total_amount":0.00000000}}"#
        ))
    );
    assert_eq!(util_fetched(&util), 0);
}

/// CS-046: a chain that is too long is refused before anything of it is read, and a height the blocks do not bear out
/// is found out.
#[test]
fn the_height_is_bounded_and_checked() {
    let chain_of = |height: u32| {
        let mut chain = Chain::new();
        chain.mine(&[0x51], &[]);
        chain.mine(&[0x51], &[]);
        chain.height = Some(height);
        Util::new(&REGTEST, chain, false)
    };
    let util = chain_of(50_001);
    assert_eq!(
        written(&util, "[\"start\",[\"raw(51)\"]]"),
        refused(
            -1,
            "The chain has 50001 blocks. The node keeps no set of unspent outputs, and at most 50000 blocks are scanned for them"
        )
    );
    assert_eq!(util_fetched(&util), 0);
    let util = chain_of(1);
    assert_eq!(
        written(&util, "[\"start\",[\"raw(51)\"]]"),
        refused(-32603, "The chain does not go back to its first block")
    );
    let util = chain_of(4);
    assert_eq!(
        written(&util, "[\"start\",[\"raw(51)\"]]"),
        refused(-5, "Block not found")
    );
    let util = chain_of(2);
    *util.chain().fails.lock().unwrap() = Some(QueryError::NotServing);
    assert_eq!(
        written(&util, "[\"start\",[\"raw(51)\"]]"),
        refused(-28, "Waiting for the node")
    );
    // None of them is in the way of the next.
    *util.chain().fails.lock().unwrap() = None;
    assert_eq!(text(&start(&util, "\"raw(51)\"", "txouts")), "2");
}

/// How long one end waits for the other, so that a test that fails does not hang.
const PATIENCE: Duration = Duration::from_secs(60);

/// A chain of five blocks, of which each is asked for over the first end and handed out over the second.
fn gated() -> (Util<Chain>, Receiver<()>, Sender<()>) {
    let mut chain = Chain::new();
    for _ in 0..4 {
        chain.mine(&[0x51], &[]);
    }
    let (asked, is_asked) = channel();
    let (go, may_go) = channel();
    chain.gate = Some(Gate {
        asked: Mutex::new(asked),
        go: Mutex::new(may_go),
    });
    (Util::new(&REGTEST, chain, false), is_asked, go)
}

#[test]
fn one_scan_at_a_time_with_its_progress() {
    let (util, asked, go) = gated();
    thread::scope(|scope| {
        let scan = scope.spawn(|| written(&util, "[\"start\",[\"raw(51)\"]]"));
        for progress in [0, 25, 50, 75] {
            asked.recv_timeout(PATIENCE).unwrap();
            assert_eq!(
                written(&util, "[\"status\"]"),
                Ok(format!("{{\"progress\":{progress}}}"))
            );
            assert_eq!(
                written(&util, "[\"start\",[\"raw(51)\"]]"),
                refused(
                    -8,
                    "Scan already in progress, use action \"abort\" or \"status\""
                )
            );
            go.send(()).unwrap();
        }
        let result = scan.join().unwrap().unwrap();
        assert!(
            result.starts_with("{\"success\":true,\"txouts\":4,"),
            "{result}"
        );
    });
    assert_eq!(written(&util, "[\"status\"]"), Ok("null".into()));
}

#[test]
fn a_scan_that_is_aborted_says_what_it_found() {
    let (util, asked, go) = gated();
    thread::scope(|scope| {
        let scan = scope.spawn(|| call(&util, "[\"start\",[\"raw(51)\"]]").unwrap());
        asked.recv_timeout(PATIENCE).unwrap();
        go.send(()).unwrap();
        asked.recv_timeout(PATIENCE).unwrap();
        assert_eq!(written(&util, "[\"abort\"]"), Ok("true".into()));
        go.send(()).unwrap();
        let result = scan.join().unwrap();
        assert_eq!(text(result.find_value("success")), "false");
        assert_eq!(text(result.find_value("txouts")), "2");
        assert_eq!(text(result.find_value("height")), "4");
        assert_eq!(result.find_value("unspents").len(), 2);
    });
    // The next one is not aborted.
    for _ in 0..4 {
        go.send(()).unwrap();
    }
    assert_eq!(text(&start(&util, "\"raw(51)\"", "success")), "true");
    assert_eq!(written(&util, "[\"abort\"]"), Ok("false".into()));
}

/// The launcher stops the edge first, which says so: a scan that runs ends, and none begins.
#[test]
fn a_scan_ends_when_the_process_is_to_stop() {
    let (util, asked, go) = gated();
    let shutting_down = refused(-9, "Shutting down");
    thread::scope(|scope| {
        let scan = scope.spawn(|| written(&util, "[\"start\",[\"raw(51)\"]]"));
        asked.recv_timeout(PATIENCE).unwrap();
        util.interrupt();
        go.send(()).unwrap();
        assert_eq!(scan.join().unwrap(), shutting_down);
    });
    assert_eq!(util_fetched(&util), 1);
    assert_eq!(written(&util, "[\"start\",[\"raw(51)\"]]"), shutting_down);
    assert_eq!(written(&util, "[\"status\"]"), Ok("null".into()));
}
