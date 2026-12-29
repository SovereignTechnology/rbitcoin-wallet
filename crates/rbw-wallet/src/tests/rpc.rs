//! The RPCs, on a chain that is played. Expected texts are Core's.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use rbw_keys::signmessage::{MessageVerification, message_verify};
use rbw_keys::{Script, Transaction, key_io, params};

use super::{
    COIN, Fixture, NOW, at, combo, done, js, json, key, len, new_address, recorded, refused,
    script_of, st, string, text, with_checksum,
};
use crate::chain::RemovalReason;
use crate::played::{foreign, out, tx};
use crate::process::Process;

/// A coinbase of 50 coins to a new address, with blocks on it.
fn coin(fixture: &Fixture, process: &Process, label: &str, blocks: usize) -> (String, Transaction) {
    let (address, script) = new_address(process, label);
    let coinbase = fixture.chain.mine(&script, &[]);
    fixture.mine(blocks);
    (address, coinbase)
}

/// Ten coins to somebody else, the rest but a tenth to a change address.
fn spend(process: &Process, coinbase: &Transaction) -> Transaction {
    let change = script_of(process, &string(process, "getrawchangeaddress", "[]"));
    tx(
        &[out(coinbase, 0)],
        &[(10 * COIN, foreign(3)), (40 * COIN - COIN / 10, change)],
    )
}

fn pay(script: &Script, value: i64, n: u8) -> Transaction {
    tx(
        &[rbw_keys::OutPoint {
            txid: rbw_keys::Txid([n; 32]),
            index: 0,
        }],
        &[(value, script.clone())],
    )
}

fn mempool(fixture: &Fixture, tx: &Transaction) {
    fixture.chain.add_to_mempool(tx);
    fixture.chain.deliver();
}

/// The members of an object, in their order.
fn keys(value: &rbw_json::Value) -> Vec<String> {
    value
        .get_keys()
        .unwrap()
        .iter()
        .map(|key| String::from_utf8_lossy(key).into_owned())
        .collect()
}

#[test]
fn addresses_and_labels() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    assert_eq!(
        refused(&process, "getnewaddress", r#"["*"]"#),
        "-11: Invalid label name"
    );
    assert_eq!(
        refused(&process, "getnewaddress", r#"["","nothing"]"#),
        "-5: Unknown address type 'nothing'"
    );
    let address = string(&process, "getnewaddress", r#"["one"]"#);
    assert!(address.starts_with("bcrt1q"));
    assert!(string(&process, "getnewaddress", r#"["","bech32m"]"#).starts_with("bcrt1p"));
    assert!(string(&process, "getnewaddress", r#"["","p2sh-segwit"]"#).starts_with('2'));
    let legacy = string(&process, "getnewaddress", r#"["","legacy"]"#);
    assert!(legacy.starts_with(['m', 'n']));

    let info = done(&process, "getaddressinfo", &format!("[{address:?}]"));
    assert_eq!(
        keys(&info),
        [
            "address",
            "scriptPubKey",
            "ismine",
            "solvable",
            "desc",
            "parent_desc",
            "iswatchonly",
            "isscript",
            "iswitness",
            "witness_version",
            "witness_program",
            "pubkey",
            "ischange",
            "timestamp",
            "hdkeypath",
            "hdseedid",
            "hdmasterfingerprint",
            "labels",
        ]
    );
    assert_eq!(st(&info, "hdkeypath"), "m/84h/1h/0h/0/0");
    assert_eq!(js(&info, "labels"), r#"["one"]"#);
    assert_eq!(js(&info, "ischange"), "false");
    assert!(st(&info, "desc").starts_with("wpkh(["));
    assert!(st(&info, "parent_desc").contains("/84h/1h/0h]tpub"));

    let embedded = string(&process, "getnewaddress", r#"["","p2sh-segwit"]"#);
    let info = done(&process, "getaddressinfo", &format!("[{embedded:?}]"));
    assert_eq!(st(&info, "script"), "witness_v0_keyhash");
    assert!(st(&info, "embedded.address").starts_with("bcrt1q"));
    assert_eq!(st(&info, "pubkey"), st(&info, "embedded.pubkey"));

    let change = string(&process, "getrawchangeaddress", "[]");
    let info = done(&process, "getaddressinfo", &format!("[{change:?}]"));
    assert_eq!(st(&info, "hdkeypath"), "m/84h/1h/0h/1/0");
    assert_eq!(js(&info, "ischange"), "true");
    assert_eq!(js(&info, "labels"), "[]");

    assert_eq!(
        refused(&process, "getaddressinfo", r#"["x"]"#),
        // "x" is Base58 without a checksum (core:src/key_io.cpp:121-126).
        "-5: Invalid checksum or length of Base58 address (P2PKH or P2SH)"
    );
    assert_eq!(
        refused(&process, "getaddressinfo", r#"["0"]"#),
        "-5: Invalid or unsupported Segwit (Bech32) or Base58 encoding."
    );
    let script = foreign(9);
    let (_, destination) = rbw_keys::extract_destination(&script);
    let other = key_io::encode_destination(&destination, &params::REGTEST);
    let info = done(&process, "getaddressinfo", &format!("[{other:?}]"));
    assert_eq!(js(&info, "ismine"), "false");
    assert_eq!(js(&info, "solvable"), "false");
    assert_eq!(
        refused(&process, "setlabel", r#"["x","two"]"#),
        "-5: Invalid Bitcoin address"
    );
    done(&process, "setlabel", &format!(r#"[{other:?},"two"]"#));
    done(&process, "setlabel", &format!(r#"[{legacy:?},"two"]"#));
    assert_eq!(text(&process, "listlabels", "[]"), r#"["","one","two"]"#);
    assert_eq!(text(&process, "listlabels", r#"["send"]"#), r#"["two"]"#);
    assert_eq!(
        text(&process, "listlabels", r#"["receive"]"#),
        r#"["","one","two"]"#
    );
    assert_eq!(
        refused(&process, "listlabels", r#"["other"]"#),
        "-8: Invalid 'purpose' argument, must be a known purpose string, typically 'send', or 'receive'."
    );
    let by_label = done(&process, "getaddressesbylabel", r#"["two"]"#);
    assert_eq!(len(&by_label), 2);
    assert_eq!(st(by_label.find_value(&other), "purpose"), "send");
    assert_eq!(st(by_label.find_value(&legacy), "purpose"), "receive");
    assert_eq!(
        refused(&process, "getaddressesbylabel", r#"["three"]"#),
        "-11: No addresses with label three"
    );
}

#[test]
fn keypool() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    assert_eq!(
        refused(&process, "keypoolrefill", "[-1]"),
        "-8: Invalid parameter, expected valid size."
    );
    assert_eq!(text(&process, "keypoolrefill", "[12]"), "null");
    let info = done(&process, "getwalletinfo", "[]");
    assert_eq!(js(&info, "keypoolsize"), "48");
    assert_eq!(js(&info, "keypoolsize_hd_internal"), "48");
}

#[test]
fn balances() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (_, coinbase) = coin(&fixture, &process, "", 0);
    let balances = |process: &Process| json(at(&done(process, "getbalances", "[]"), "mine"));
    assert_eq!(
        balances(&process),
        r#"{"trusted":0.00000000,"untrusted_pending":0.00000000,"immature":50.00000000,"nonmempool":0.00000000}"#
    );
    let all = done(&process, "getbalances", "[]");
    assert_eq!(keys(&all), ["mine", "lastprocessedblock"]);
    assert_eq!(js(&all, "lastprocessedblock.height"), "1");
    assert_eq!(
        st(&all, "lastprocessedblock.hash"),
        fixture.chain.tip().0.to_string()
    );
    fixture.mine(99);
    assert_eq!(text(&process, "getbalance", "[]"), "0.00000000");
    fixture.mine(1);
    assert_eq!(text(&process, "getbalance", "[]"), "50.00000000");
    assert_eq!(text(&process, "getbalance", r#"["*",101]"#), "50.00000000");
    assert_eq!(text(&process, "getbalance", r#"["*",102]"#), "0.00000000");
    assert_eq!(
        refused(&process, "getbalance", r#"["x"]"#),
        "-32: dummy first argument must be excluded or set to \"*\"."
    );
    assert_eq!(
        refused(&process, "getbalance", r#"["*",0,null,true]"#),
        "-4: wallet does not have the \"avoid reuse\" feature enabled"
    );

    // Somebody's coin that is not in a block, and our own change.
    let (_, script) = new_address(&process, "");
    mempool(&fixture, &pay(&script, 7 * COIN, 1));
    let spending = spend(&process, &coinbase);
    mempool(&fixture, &spending);
    assert_eq!(
        balances(&process),
        r#"{"trusted":39.90000000,"untrusted_pending":7.00000000,"immature":0.00000000,"nonmempool":0.00000000}"#
    );
    assert_eq!(text(&process, "getbalance", r#"["*",1]"#), "0.00000000");
    // The spending transaction leaves the mempool.
    fixture
        .chain
        .remove_from_mempool(&spending.txid(), RemovalReason::Expiry);
    fixture.chain.deliver();
    assert_eq!(
        balances(&process),
        r#"{"trusted":50.00000000,"untrusted_pending":7.00000000,"immature":0.00000000,"nonmempool":-50.00000000}"#
    );
    assert_eq!(text(&process, "getbalance", "[]"), "0.00000000");
}

#[test]
fn received() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (address, script) = new_address(&process, "shop");
    let (empty, _) = new_address(&process, "shop");
    let one = pay(&script, 3 * COIN, 1);
    fixture.chain.mine(&foreign(1), std::slice::from_ref(&one));
    fixture.mine(1);
    let two = pay(&script, 4 * COIN, 2);
    mempool(&fixture, &two);
    let by = |params: &str| text(&process, "getreceivedbyaddress", params);
    assert_eq!(by(&format!("[{address:?}]")), "3.00000000");
    assert_eq!(by(&format!("[{address:?},0]")), "7.00000000");
    assert_eq!(by(&format!("[{address:?},3]")), "0.00000000");
    assert_eq!(
        text(&process, "getreceivedbylabel", r#"["shop",0]"#),
        "7.00000000"
    );
    assert_eq!(
        refused(&process, "getreceivedbylabel", r#"["x"]"#),
        "-4: Label not found in wallet"
    );
    assert_eq!(
        refused(&process, "getreceivedbyaddress", r#"["x"]"#),
        "-5: Invalid Bitcoin address"
    );
    let (_, destination) = rbw_keys::extract_destination(&foreign(9));
    let other = key_io::encode_destination(&destination, &params::REGTEST);
    assert_eq!(
        refused(&process, "getreceivedbyaddress", &format!("[{other:?}]")),
        "-4: Address not found in wallet"
    );
    assert_eq!(
        text(&process, "listreceivedbyaddress", "[]"),
        format!(
            r#"[{{"address":"{address}","amount":3.00000000,"confirmations":2,"label":"shop","txids":["{}"]}}]"#,
            one.txid()
        )
    );
    let all = done(&process, "listreceivedbyaddress", "[0,true]");
    assert_eq!(len(&all), 2);
    for entry in all.get_values().unwrap() {
        if st(entry, "address") == empty {
            assert_eq!(js(entry, "amount"), "0.00000000");
            assert_eq!(js(entry, "confirmations"), "0");
            assert_eq!(js(entry, "txids"), "[]");
        } else {
            assert_eq!(js(entry, "amount"), "7.00000000");
            assert_eq!(js(entry, "confirmations"), "0");
        }
    }
    assert_eq!(
        len(&done(
            &process,
            "listreceivedbyaddress",
            &format!("[0,true,null,{empty:?}]")
        )),
        1
    );
    assert_eq!(
        refused(&process, "listreceivedbyaddress", r#"[0,true,null,"x"]"#),
        "-4: address_filter parameter was invalid"
    );
    assert_eq!(
        text(&process, "listreceivedbylabel", "[]"),
        r#"[{"amount":3.00000000,"confirmations":2,"label":"shop"}]"#
    );

    // A coinbase counts when it is mature, or asked for.
    let (mined, _) = coin(&fixture, &process, "mined", 0);
    assert_eq!(by(&format!("[{mined:?}]")), "0.00000000");
    assert_eq!(by(&format!("[{mined:?},1,true]")), "50.00000000");
    assert_eq!(
        len(&done(
            &process,
            "listreceivedbylabel",
            "[1,false,null,true]"
        )),
        2
    );
}

#[test]
fn transactions() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (address, coinbase) = coin(&fixture, &process, "mined", 100);
    let spending = spend(&process, &coinbase);
    mempool(&fixture, &spending);

    let list = done(&process, "listtransactions", "[]");
    assert_eq!(len(&list), 2);
    assert_eq!(
        keys(at(&list, "0")),
        [
            "address",
            "parent_descs",
            "category",
            "amount",
            "label",
            "vout",
            "abandoned",
            "confirmations",
            "generated",
            "blockhash",
            "blockheight",
            "blockindex",
            "blocktime",
            "txid",
            "wtxid",
            "alternate_wtxids",
            "walletconflicts",
            "mempoolconflicts",
            "time",
            "timereceived",
        ]
    );
    assert_eq!(st(&list, "0.address"), address);
    assert_eq!(st(&list, "0.category"), "generate");
    assert_eq!(js(&list, "0.confirmations"), "101");
    assert_eq!(js(&list, "0.blocktime"), "1000600");
    assert_eq!(js(&list, "0.time"), "1000600");
    assert_eq!(js(&list, "0.timereceived"), NOW.to_string());
    assert_eq!(
        keys(at(&list, "1")),
        [
            "address",
            "category",
            "amount",
            "vout",
            "fee",
            "confirmations",
            "trusted",
            "txid",
            "wtxid",
            "alternate_wtxids",
            "walletconflicts",
            "mempoolconflicts",
            "time",
            "timereceived",
            "abandoned",
        ]
    );
    assert_eq!(st(&list, "1.category"), "send");
    assert_eq!(js(&list, "1.amount"), "-10.00000000");
    assert_eq!(js(&list, "1.fee"), "-0.10000000");
    assert_eq!(js(&list, "1.trusted"), "true");
    assert_eq!(
        json(at(&done(&process, "listtransactions", r#"["*",1,1]"#), "0")),
        json(at(&list, "0"))
    );
    assert_eq!(text(&process, "listtransactions", r#"["*",10,2]"#), "[]");
    assert_eq!(len(&done(&process, "listtransactions", r#"["mined"]"#)), 1);
    for (params, error) in [
        (
            r#"[""]"#,
            "-8: Label argument must be a valid label name or \"*\".",
        ),
        (r#"["*",-1]"#, "-8: Negative count"),
        (r#"["*",1,-1]"#, "-8: Negative from"),
    ] {
        assert_eq!(refused(&process, "listtransactions", params), error);
    }

    let got = done(
        &process,
        "gettransaction",
        &format!(r#"["{}",true,true]"#, spending.txid()),
    );
    assert_eq!(
        keys(&got),
        [
            "amount",
            "fee",
            "confirmations",
            "trusted",
            "txid",
            "wtxid",
            "alternate_wtxids",
            "walletconflicts",
            "mempoolconflicts",
            "time",
            "timereceived",
            "details",
            "hex",
            "decoded",
            "lastprocessedblock",
        ]
    );
    assert_eq!(js(&got, "amount"), "-10.00000000");
    assert_eq!(js(&got, "fee"), "-0.10000000");
    assert_eq!(len(at(&got, "details")), 1);
    assert_eq!(
        keys(at(&got, "details.0")),
        ["address", "category", "amount", "vout", "fee", "abandoned"]
    );
    assert_eq!(js(&got, "decoded.vin.0.vout"), "0");
    assert_eq!(st(&got, "decoded.txid"), spending.txid().to_string());
    assert_eq!(
        refused(
            &process,
            "gettransaction",
            &format!(r#"["{}"]"#, "00".repeat(32))
        ),
        "-5: Invalid or non-wallet transaction id"
    );
    assert_eq!(
        refused(&process, "gettransaction", r#"["00"]"#),
        "-8: txid must be of length 64 (not 2, for '00')"
    );

    // It confirms.
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&spending));
    fixture.chain.deliver();
    let got = done(
        &process,
        "gettransaction",
        &format!(r#"["{}"]"#, spending.txid()),
    );
    assert_eq!(js(&got, "confirmations"), "1");
    assert_eq!(js(&got, "blockindex"), "1");
    assert_eq!(js(&got, "blockheight"), "102");
    // The last transaction's time and this one's.
    assert_eq!(js(&got, "timereceived"), NOW.to_string());

    // A wallet that is read again says the same.
    let before = text(&process, "listtransactions", "[]");
    done(&process, "unloadwallet", r#"["w"]"#);
    done(&process, "loadwallet", r#"["w"]"#);
    assert_eq!(text(&process, "listtransactions", "[]"), before);
}

#[test]
fn bip125_when_it_is_asked_for() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    config.deprecated_rpc = vec![b"bip125".to_vec()];
    let process = fixture.process_with(config);
    done(&process, "createwallet", r#"["w"]"#);
    coin(&fixture, &process, "", 0);
    let list = done(&process, "listtransactions", "[]");
    assert_eq!(st(&list, "0.bip125-replaceable"), "no");
}

#[test]
fn since_a_block() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (_, script) = new_address(&process, "shop");
    fixture.mine(3);
    let start = fixture.chain.tip().0;
    let one = pay(&script, COIN, 1);
    fixture.chain.mine(&foreign(1), std::slice::from_ref(&one));
    fixture.chain.deliver();
    let orphan = fixture.chain.tip().0;
    let since = |block: rbw_walletdb::wallet_tx::BlockHash| {
        done(&process, "listsinceblock", &format!(r#"["{block}"]"#))
    };
    let result = since(start);
    assert_eq!(keys(&result), ["transactions", "removed", "lastblock"]);
    assert_eq!(len(at(&result, "transactions")), 1);
    assert_eq!(js(&result, "removed"), "[]");
    assert_eq!(st(&result, "lastblock"), orphan.to_string());
    assert_eq!(len(at(&since(orphan), "transactions")), 0);

    // Its block is of another chain now, and it is in none.
    fixture.chain.disconnect(1, false);
    fixture.mine(2);
    let result = since(orphan);
    assert_eq!(len(at(&result, "transactions")), 1);
    assert_eq!(len(at(&result, "removed")), 1);
    assert_eq!(js(&result, "removed.0.confirmations"), "0");
    assert_eq!(st(&result, "removed.0.txid"), one.txid().to_string());
    let without = done(
        &process,
        "listsinceblock",
        &format!(r#"["{orphan}",1,null,false]"#),
    );
    assert_eq!(keys(&without), ["transactions", "lastblock"]);
    let deep = done(&process, "listsinceblock", r#"["",3]"#);
    assert_eq!(st(&deep, "lastblock"), start.to_string());
    for (params, error) in [
        (format!(r#"["{}"]"#, "11".repeat(32)), "-5: Block not found"),
        (format!(r#"["{start}",0]"#), "-8: Invalid parameter"),
    ] {
        assert_eq!(refused(&process, "listsinceblock", &params), error);
    }
    let labelled = |label: &str| {
        let params = format!(r#"{{"blockhash":"{start}","label":"{label}"}}"#);
        len(at(
            &done(&process, "listsinceblock", &params),
            "transactions",
        ))
    };
    assert_eq!(labelled("shop"), 1);
    assert_eq!(labelled("x"), 0);
}

#[test]
fn abandon() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (_, coinbase) = coin(&fixture, &process, "", 100);
    let spending = spend(&process, &coinbase);
    mempool(&fixture, &spending);
    let params = format!(r#"["{}"]"#, spending.txid());
    let not_eligible = "-5: Transaction not eligible for abandonment";
    assert_eq!(
        refused(&process, "abandontransaction", &params),
        not_eligible
    );
    assert_eq!(
        refused(
            &process,
            "abandontransaction",
            &format!(r#"["{}"]"#, coinbase.txid())
        ),
        not_eligible
    );
    assert_eq!(
        refused(
            &process,
            "abandontransaction",
            &format!(r#"["{}"]"#, "00".repeat(32))
        ),
        "-5: Invalid or non-wallet transaction id"
    );
    fixture
        .chain
        .remove_from_mempool(&spending.txid(), RemovalReason::SizeLimit);
    fixture.chain.deliver();
    assert_eq!(text(&process, "abandontransaction", &params), "null");
    assert_eq!(text(&process, "getbalance", "[]"), "50.00000000");
    let list = done(&process, "listtransactions", "[]");
    assert_eq!(js(&list, "1.abandoned"), "true");
    // It stays so, and comes back with the mempool.
    done(&process, "unloadwallet", r#"["w"]"#);
    done(&process, "loadwallet", r#"["w"]"#);
    assert_eq!(text(&process, "getbalance", "[]"), "50.00000000");
    mempool(&fixture, &spending);
    assert_eq!(text(&process, "getbalance", "[]"), "39.90000000");
    let list = done(&process, "listtransactions", "[]");
    assert_eq!(js(&list, "1.abandoned"), "false");
}

#[test]
fn locked_coins() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (_, coinbase) = coin(&fixture, &process, "", 0);
    let (_, second) = coin(&fixture, &process, "", 100);
    let output =
        |tx: &Transaction, vout: i32| format!(r#"[{{"txid":"{}","vout":{vout}}}]"#, tx.txid());
    let one = output(&coinbase, 0);
    for (params, error) in [
        (
            format!("[false,{}]", output(&coinbase, 1)),
            "-8: Invalid parameter, vout index out of bounds",
        ),
        (
            format!("[false,{}]", output(&coinbase, -1)),
            "-8: Invalid parameter, vout cannot be negative",
        ),
        (
            format!(r#"[false,[{{"txid":"{}","vout":0}}]]"#, "00".repeat(32)),
            "-8: Invalid parameter, unknown transaction",
        ),
        (
            format!("[true,{one}]"),
            "-8: Invalid parameter, expected locked output",
        ),
        (r#"[false,[{"vout":0}]]"#.to_owned(), "-3: Missing txid"),
    ] {
        assert_eq!(refused(&process, "lockunspent", &params), error);
    }
    assert_eq!(
        text(&process, "lockunspent", &format!("[false,{one}]")),
        "true"
    );
    assert_eq!(
        refused(&process, "lockunspent", &format!("[false,{one}]")),
        "-8: Invalid parameter, output already locked"
    );
    assert_eq!(
        text(
            &process,
            "lockunspent",
            &format!("[false,{},true]", output(&second, 0))
        ),
        "true"
    );
    assert_eq!(len(&done(&process, "listlockunspent", "[]")), 2);
    done(&process, "unloadwallet", r#"["w"]"#);
    done(&process, "loadwallet", r#"["w"]"#);
    assert_eq!(
        text(&process, "listlockunspent", "[]"),
        format!(r#"[{{"txid":"{}","vout":0}}]"#, second.txid())
    );
    // A spent coin is not locked any more.
    let spending = spend(&process, &second);
    mempool(&fixture, &spending);
    assert_eq!(text(&process, "listlockunspent", "[]"), "[]");
    assert_eq!(
        refused(
            &process,
            "lockunspent",
            &format!("[false,{}]", output(&second, 0))
        ),
        "-8: Invalid parameter, expected unspent output"
    );
    done(&process, "lockunspent", &format!("[false,{one},true]"));
    assert_eq!(text(&process, "lockunspent", "[true]"), "true");
    assert_eq!(text(&process, "listlockunspent", "[]"), "[]");
}

#[test]
fn groupings() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (a, one) = coin(&fixture, &process, "a", 0);
    let (_, two) = coin(&fixture, &process, "b", 100);
    assert_eq!(len(&done(&process, "listaddressgroupings", "[]")), 2);
    let change = string(&process, "getrawchangeaddress", "[]");
    let spending = tx(
        &[out(&one, 0), out(&two, 0)],
        &[
            (60 * COIN, foreign(3)),
            (39 * COIN, script_of(&process, &change)),
        ],
    );
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&spending));
    fixture.chain.deliver();
    let groups = done(&process, "listaddressgroupings", "[]");
    assert_eq!(len(&groups), 1);
    let group = at(&groups, "0");
    assert_eq!(len(group), 3);
    let has = |entry: &str| {
        group
            .get_values()
            .unwrap()
            .iter()
            .any(|one| json(one) == entry)
    };
    assert!(has(&format!(r#"["{a}",0.00000000,"a"]"#)));
    assert!(has(&format!(r#"["{change}",39.00000000]"#)));
}

#[test]
fn flags() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    for (params, error) in [
        (r#"["nothing"]"#, "-8: Unknown wallet flag: nothing"),
        (
            r#"["disable_private_keys"]"#,
            "-8: Wallet flag is immutable: disable_private_keys",
        ),
        (
            r#"["avoid_reuse",false]"#,
            "-8: Wallet flag is already set to false: avoid_reuse",
        ),
    ] {
        assert_eq!(refused(&process, "setwalletflag", params), error);
    }
    assert_eq!(
        text(&process, "setwalletflag", r#"["avoid_reuse"]"#),
        r#"{"flag_name":"avoid_reuse","flag_state":true,"warnings":"You need to rescan the blockchain in order to correctly mark used destinations in the past. Until this is done, some destinations may be considered unused, even if the opposite is the case."}"#
    );
    // A coin to an address that was spent from.
    let (_, script) = new_address(&process, "");
    let coinbase = fixture.chain.mine(&script, &[]);
    fixture.mine(100);
    let spending = spend(&process, &coinbase);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&spending));
    let again = pay(&script, 2 * COIN, 7);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&again));
    fixture.chain.deliver();
    assert_eq!(
        js(&done(&process, "getbalances", "[]"), "mine"),
        r#"{"trusted":39.90000000,"untrusted_pending":0.00000000,"immature":0.00000000,"nonmempool":0.00000000,"used":2.00000000}"#
    );
    assert_eq!(text(&process, "getbalance", "[]"), "39.90000000");
    assert_eq!(
        text(&process, "getbalance", r#"["*",0,null,false]"#),
        "41.90000000"
    );
    assert_eq!(
        text(&process, "setwalletflag", r#"["avoid_reuse",false]"#),
        r#"{"flag_name":"avoid_reuse","flag_state":false}"#
    );
}

/// The text of an import, with the rest of its members.
fn descriptor(text: &str, rest: &str) -> String {
    format!(r#"[[{{"desc":"{}"{rest}}}]]"#, with_checksum(text))
}

#[test]
fn import_errors() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let private = combo(&key(5));
    let wpkh = private.replace("combo", "wpkh");
    let public = format!(
        "wpkh({})",
        rbw_coreutil::hex_str(key(5).pub_key().as_bytes())
    );
    let now = r#","timestamp":"now""#;
    for (text, rest, code, message) in [
        (
            &wpkh,
            r#","timestamp":"now","range":[0,1]"#,
            "-8",
            "Range should not be specified for an un-ranged descriptor",
        ),
        (
            &wpkh,
            r#","timestamp":"now","active":true"#,
            "-8",
            "Active descriptors must be ranged",
        ),
        (
            &wpkh,
            r#","timestamp":"now","internal":true,"label":"x""#,
            "-8",
            "Internal addresses should not have a label",
        ),
        (
            &public,
            now,
            "-4",
            "Cannot import descriptor without private keys to a wallet with private keys enabled",
        ),
        (
            &"wpkh(x)".to_owned(),
            now,
            "-5",
            "wpkh(): key 'x' is not valid",
        ),
    ] {
        let result = done(&process, "importdescriptors", &descriptor(text, rest));
        assert_eq!(js(&result, "0.success"), "false", "{message}");
        assert_eq!(js(&result, "0.error.code"), code, "{message}");
        assert_eq!(st(&result, "0.error.message"), message);
    }
    let result = done(&process, "importdescriptors", r#"[[{"timestamp":0}]]"#);
    assert_eq!(st(&result, "0.error.message"), "Descriptor not found.");
    let result = done(
        &process,
        "importdescriptors",
        &format!(r#"[[{{"desc":"{wpkh}","timestamp":0}}]]"#),
    );
    assert_eq!(st(&result, "0.error.message"), "Missing checksum");
    assert_eq!(
        refused(&process, "importdescriptors", &descriptor(&wpkh, "")),
        "-3: Missing required timestamp field for key"
    );
    assert_eq!(
        refused(
            &process,
            "importdescriptors",
            &descriptor(&wpkh, r#","timestamp":"x""#)
        ),
        "-3: Expected number or \"now\" timestamp value for key. got type string"
    );

    let watch = Fixture::new();
    let process = watch.process();
    done(&process, "createwallet", r#"["w",true]"#);
    let result = done(&process, "importdescriptors", &descriptor(&wpkh, now));
    assert_eq!(
        st(&result, "0.error.message"),
        "Cannot import private keys to a wallet with private keys disabled"
    );
    assert_eq!(
        refused(&process, "listdescriptors", "[true]"),
        "-4: Can't get private descriptor string for watch-only wallets"
    );
    assert_eq!(
        refused(&process, "encryptwallet", r#"["x"]"#),
        "-16: Error: wallet does not contain private keys, nothing to encrypt."
    );
}

#[test]
fn import_and_rescan() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let script = Script::new().op(0).data(&key(5).pub_key().id().0);
    let coinbase = fixture.chain.mine(&script, &[]);
    fixture.mine(100);
    assert_eq!(text(&process, "listtransactions", "[]"), "[]");
    let wpkh = combo(&key(5)).replace("combo", "wpkh");
    // Its blocks are not read.
    let params = descriptor(&wpkh, r#","timestamp":"now","label":"found""#);
    assert_eq!(
        text(&process, "importdescriptors", &params),
        r#"[{"success":true}]"#
    );
    assert_eq!(
        fixture
            .lines
            .count("importdescriptors: a descriptor with private keys was imported"),
        1
    );
    assert_eq!(text(&process, "getbalance", "[]"), "0.00000000");
    let tip = Some(fixture.chain.tip().0);
    assert_eq!(recorded(&process), tip);
    // They are.
    let params = descriptor(&wpkh, r#","timestamp":0,"label":"found""#);
    assert_eq!(
        text(&process, "importdescriptors", &params),
        r#"[{"success":true}]"#
    );
    assert_eq!(
        fixture
            .lines
            .count("importdescriptors: a descriptor with private keys was imported"),
        2
    );
    assert_eq!(text(&process, "getbalance", "[]"), "50.00000000");
    assert_eq!(text(&process, "listlabels", "[]"), r#"["found"]"#);
    let got = done(
        &process,
        "gettransaction",
        &format!(r#"["{}"]"#, coinbase.txid()),
    );
    assert_eq!(js(&got, "confirmations"), "101");
    assert_eq!(fixture.lines.count("Rescan completed"), 2);
    assert_eq!(recorded(&process), tip);

    // A block of it is not there.
    fixture.chain.prune(0);
    fixture.chain.prune(1);
    let wpkh = combo(&key(6)).replace("combo", "wpkh");
    let result = done(
        &process,
        "importdescriptors",
        &descriptor(&wpkh, r#","timestamp":0"#),
    );
    assert_eq!(js(&result, "0.success"), "false");
    assert_eq!(js(&result, "0.error.code"), "-1");
    assert!(st(&result, "0.error.message").starts_with(
        "Rescan failed for descriptor with timestamp 0. There was an error reading a block from time "
    ));
    assert!(st(&result, "0.error.message").contains("This error could be caused by pruning"));
    assert_eq!(recorded(&process), tip);
}

/// A chain whose first block pays a key that is not the wallet's, with this many blocks after it, and the import of the key.
fn old_payment(blocks: usize) -> (Fixture, Process, String) {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let script = Script::new().op(0).data(&key(5).pub_key().id().0);
    fixture.chain.mine(&script, &[]);
    fixture.mine(blocks);
    let wpkh = combo(&key(5)).replace("combo", "wpkh");
    let import = descriptor(&wpkh, r#","timestamp":0,"label":"found""#);
    (fixture, process, import)
}

/// The process ends while an import reads the old blocks. The call says so, and the next process reads on (`spec/04`
/// CS-012).
#[test]
fn an_import_that_the_end_of_the_process_cuts_short() {
    // The progress is saved with every block, or never.
    for (step, read) in [(60_000, Some(50)), (0, None)] {
        let (fixture, process, import) = old_payment(100);
        fixture.host.step.store(step, Ordering::Relaxed);
        let chain = Arc::clone(&fixture.chain);
        fixture.chain.when_read(50, move || {
            chain.shutdown.store(true, Ordering::Relaxed);
        });
        assert_eq!(
            refused(&process, "importdescriptors", &import),
            "-1: The descriptors were imported, but the wallet is closing before their old blocks were read. They are read when it is loaded again."
        );
        let expected = read.map(|height| fixture.chain.hash_at(height));
        assert_eq!(recorded(&process), expected);
        process.stop();
        drop(process);
        fixture.chain.shutdown.store(false, Ordering::Relaxed);
        fixture.host.step.store(0, Ordering::Relaxed);

        let process = fixture.process();
        fixture.lines.clear();
        done(&process, "loadwallet", r#"["w"]"#);
        let from = format!("(from block {})", read.unwrap_or_default());
        assert_eq!(fixture.lines.count(&from), 1);
        assert_eq!(text(&process, "getbalance", "[]"), "50.00000000");
        assert_eq!(recorded(&process), Some(fixture.chain.tip().0));
    }
}

/// The same with a node that prunes: a file that stood at an old block could not be loaded once that block is gone. So it
/// stays where it is, and the call names what is left to do.
#[test]
fn an_import_that_is_cut_short_with_a_node_that_prunes() {
    let (fixture, process, import) = old_payment(100);
    let before = recorded(&process);
    assert!(before.is_some());
    fixture.chain.prune(0);
    let chain = Arc::clone(&fixture.chain);
    fixture.chain.when_read(50, move || {
        chain.shutdown.store(true, Ordering::Relaxed);
    });
    assert_eq!(
        refused(&process, "importdescriptors", &import),
        "-1: The descriptors were imported, but the wallet is closing before their old blocks were read. Use rescanblockchain when it is loaded again."
    );
    assert_eq!(recorded(&process), before);
}

/// The node goes away while an import reads the old blocks. The file goes on saying so, past new blocks, another import and a
/// rescan that begins later, until a rescan has read them.
#[test]
fn an_import_that_the_node_cuts_short() {
    let (fixture, process, import) = old_payment(100);
    let chain = Arc::clone(&fixture.chain);
    fixture
        .chain
        .when_read(1, move || chain.away.store(true, Ordering::Relaxed));
    assert!(refused(&process, "importdescriptors", &import).starts_with("-28: "));
    fixture.chain.away.store(false, Ordering::Relaxed);
    assert_eq!(recorded(&process), None);
    // A backup is told so as well (CS-070).
    let backup = fixture.dir.path().join("backup.dat");
    done(&process, "backupwallet", &format!("[{backup:?}]"));
    let line =
        "Old blocks of an import are not read yet: the last block that the backup knows is none";
    assert_eq!(fixture.lines.count(line), 1);
    coin(&fixture, &process, "", 1);
    assert_eq!(recorded(&process), None);
    let wpkh = combo(&key(6)).replace("combo", "wpkh");
    let now = descriptor(&wpkh, r#","timestamp":"now""#);
    assert_eq!(
        text(&process, "importdescriptors", &now),
        r#"[{"success":true}]"#
    );
    done(&process, "rescanblockchain", "[60]");
    assert_eq!(recorded(&process), None);
    let found = |process: &Process| len(&done(process, "getaddressesbylabel", r#"["found"]"#));
    assert_eq!(found(&process), 1);
    let received = r#"["found"]"#;
    assert_eq!(text(&process, "getreceivedbylabel", received), "0.00000000");
    done(&process, "rescanblockchain", "[]");
    assert_eq!(recorded(&process), Some(fixture.chain.tip().0));
    assert_eq!(
        text(&process, "getreceivedbylabel", received),
        "50.00000000"
    );
}

/// How many blocks the filters passed by is logged at the end, also when the last of them were checked on the way, before the
/// progress was saved (`spec/04` CS-042).
#[test]
fn the_totals_of_a_fast_rescan() {
    for step in [0, 60_000] {
        let (fixture, process, import) = old_payment(10);
        // The last block is read, so nothing is left to check after it.
        let script = Script::new().op(0).data(&key(5).pub_key().id().0);
        fixture.chain.mine(&script, &[]);
        fixture.chain.deliver();
        fixture.chain.with_filters();
        fixture.host.step.store(step, Ordering::Relaxed);
        done(&process, "importdescriptors", &import);
        // The first block of the chain, and the ten between the two payments.
        let line = "Fast rescan: 11 blocks skipped by the filters, 11 of them checked by hand";
        assert_eq!(fixture.lines.count(line), 1, "{step}");
    }
}

/// The user ends the rescan of an import, or the import is told that it failed: the file stands where Core's does.
#[test]
fn an_import_whose_end_the_caller_knows() {
    // So few blocks that each one that a filter passes by is checked.
    let (fixture, process, import) = old_payment(10);
    let tip = Some(fixture.chain.tip().0);
    let wallet = Arc::clone(process.wallet().unwrap().shared());
    fixture.chain.when_read(5, move || wallet.abort_rescan());
    assert_eq!(
        refused(&process, "importdescriptors", &import),
        "-1: Rescan aborted by user."
    );
    assert_eq!(recorded(&process), tip);

    let script = Script::new().op(0).data(&key(5).pub_key().id().0);
    fixture.chain.with_filters_hiding(&script);
    let result = done(&process, "importdescriptors", &import);
    assert_eq!(js(&result, "0.success"), "false");
    assert!(st(&result, "0.error.message").starts_with("Rescan failed for descriptor"));
    assert_eq!(recorded(&process), tip);
}

/// The parser finds a key that is there twice in the first path of `<a;b>` only. Each path is stored as a descriptor of its
/// own, and the load refuses the second (`spec/03a` WK-311).
#[test]
fn a_key_that_is_twice_in_a_later_path() {
    let public = |seed: u8| {
        let key = rbw_keys::ExtKey::from_seed(&[seed; 32]).unwrap().neuter();
        let text = key_io::encode_ext_pub_key(&key, &params::REGTEST).unwrap();
        text.expose().to_string()
    };
    let (first, second) = (public(7), public(8));
    let import = |way_back: &str| {
        descriptor(
            &format!(
                "wsh(or_d(multi(2,{first}/<0;1>/*,{second}/<0;1>/*),and_v(v:pkh({second}/{way_back}/*),older(4320))))"
            ),
            r#","timestamp":"now","active":true"#,
        )
    };
    let fixture = Fixture::new();
    let process = fixture.process();
    done(&process, "createwallet", r#"["w",true]"#);
    let before = recorded(&process);
    let result = done(&process, "importdescriptors", &import("<2;1>"));
    assert_eq!(js(&result, "0.success"), "false");
    assert_eq!(js(&result, "0.error.code"), "-5");
    assert_eq!(
        st(&result, "0.error.message"),
        "Path 2 of 2 of the descriptor is no valid descriptor of its own, for example because a key is there twice"
    );
    assert_eq!(recorded(&process), before);
    let count = |process: &Process| len(at(&done(process, "listdescriptors", "[]"), "descriptors"));
    assert_eq!(count(&process), 0);
    let result = done(&process, "importdescriptors", &import("<2;3>"));
    assert_eq!(js(&result, "0.success"), "true");
    process.stop();
    drop(process);
    let process = fixture.process();
    done(&process, "loadwallet", r#"["w"]"#);
    assert_eq!(count(&process), 2);
}

#[test]
fn import_a_range() {
    let fixture = Fixture::new();
    let process = fixture.process();
    done(&process, "createwallet", r#"["w",false,true]"#);
    let master = rbw_keys::ExtKey::from_seed(&[7; 32]).unwrap();
    let master = key_io::encode_ext_key(&master, &params::REGTEST);
    let text_of = |path: &str| format!("wpkh({}/{path}/*)", master.expose());
    let result = done(
        &process,
        "importdescriptors",
        &descriptor(
            &text_of("84h/1h/0h/0"),
            r#","timestamp":"now","active":true"#,
        ),
    );
    assert_eq!(js(&result, "0.success"), "true");
    assert_eq!(
        js(&result, "0.warnings"),
        r#"["Range not given, using default keypool range"]"#
    );
    let result = done(
        &process,
        "importdescriptors",
        &descriptor(
            &text_of("84h/1h/0h/1"),
            r#","timestamp":"now","active":true,"internal":true,"range":[2,5],"next_index":3"#,
        ),
    );
    assert_eq!(json(&result), r#"[{"success":true}]"#);
    let result = done(
        &process,
        "importdescriptors",
        &descriptor(
            &text_of("1h"),
            r#","timestamp":"now","range":[2,5],"next_index":6"#,
        ),
    );
    assert_eq!(st(&result, "0.error.message"), "next_index is out of range");
    // Importing keeps a blank wallet blank (core:test/functional/wallet_blank.py:24-34).
    let info = done(&process, "getwalletinfo", "[]");
    assert_eq!(js(&info, "blank"), "true");

    let listed = done(&process, "listdescriptors", "[]");
    assert_eq!(keys(&listed), ["wallet_name", "descriptors"]);
    assert_eq!(len(at(&listed, "descriptors")), 2);
    for one in at(&listed, "descriptors").get_values().unwrap() {
        assert_eq!(
            keys(one),
            [
                "desc",
                "timestamp",
                "active",
                "internal",
                "range",
                "next",
                "next_index"
            ]
        );
        assert!(st(one, "desc").contains("tpub"));
        let internal = js(one, "internal") == "true";
        assert_eq!(js(one, "next"), if internal { "3" } else { "0" });
        // The keypool is filled.
        assert_eq!(js(one, "range"), if internal { "[2,12]" } else { "[0,9]" });
    }
    let change = string(&process, "getrawchangeaddress", "[]");
    let info = done(&process, "getaddressinfo", &format!("[{change:?}]"));
    assert_eq!(st(&info, "hdkeypath"), "m/84h/1h/0h/1/3");
    assert_eq!(
        refused(&process, "getnewaddress", r#"["","bech32m"]"#),
        "-12: Error: No bech32m addresses available."
    );

    // A descriptor for another type, from the same key.
    let keys_of = done(&process, "gethdkeys", r#"[{"active_only":true}]"#);
    assert_eq!(len(&keys_of), 1);
    assert_eq!(
        keys(at(&keys_of, "0")),
        ["xpub", "has_private", "descriptors"]
    );
    assert_eq!(js(&keys_of, "0.has_private"), "true");
    assert_eq!(len(at(&keys_of, "0.descriptors")), 2);
    let with_private = done(&process, "gethdkeys", r#"[{"private":true}]"#);
    assert_eq!(st(&with_private, "0.xprv"), master.expose());
    let made = done(&process, "createwalletdescriptor", r#"["bech32m"]"#);
    assert_eq!(len(at(&made, "descs")), 2);
    assert!(string(&process, "getnewaddress", r#"["","bech32m"]"#).starts_with("bcrt1p"));
    assert_eq!(
        refused(&process, "createwalletdescriptor", r#"["bech32m"]"#),
        "-4: Descriptor already exists"
    );
    assert_eq!(
        refused(
            &process,
            "createwalletdescriptor",
            r#"["legacy",{"hdkey":"x"}]"#
        ),
        "-5: Unable to parse HD key. Please provide a valid xpub"
    );
    let other = rbw_keys::ExtKey::from_seed(&[8; 32]).unwrap().neuter();
    let other = key_io::encode_ext_pub_key(&other, &params::REGTEST).unwrap();
    assert_eq!(
        refused(
            &process,
            "createwalletdescriptor",
            &format!(r#"["legacy",{{"hdkey":"{}"}}]"#, other.expose())
        ),
        format!("-5: Private key for {} is not known", other.expose())
    );
    assert_eq!(
        refused(&process, "createwalletdescriptor", r#"["nothing"]"#),
        "-5: Unknown address type 'nothing'"
    );
}

#[test]
fn backup() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (address, _) = new_address(&process, "kept");
    let path = fixture.dir.path().join("backup.dat");
    assert_eq!(
        text(
            &process,
            "backupwallet",
            &format!("[{:?}]", path.display().to_string())
        ),
        "null"
    );
    assert_eq!(
        refused(
            &process,
            "backupwallet",
            &format!(
                "[{:?}]",
                fixture.dir.path().join("x/y").display().to_string()
            )
        ),
        "-4: Error: Wallet backup failed!"
    );
    process.stop();
    let folder = fixture.dir.path().join("restored");
    std::fs::create_dir(&folder).unwrap();
    std::fs::copy(&path, folder.join("wallet.dat")).unwrap();
    let mut config = fixture.config();
    config.file.place = rbw_ipc::WalletPlace::Folder(folder);
    let process = fixture.process_with(config);
    done(&process, "loadwallet", r#"["w"]"#);
    assert_eq!(
        text(&process, "getaddressesbylabel", r#"["kept"]"#),
        format!(r#"{{"{address}":{{"purpose":"receive"}}}}"#)
    );
}

#[test]
fn sign_a_message() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let legacy = string(&process, "getnewaddress", r#"["","legacy"]"#);
    let signature = string(&process, "signmessage", &format!(r#"[{legacy:?},"hello"]"#));
    assert_eq!(
        message_verify(&legacy, &signature, "hello", &params::REGTEST),
        MessageVerification::Verified
    );
    let bech32 = string(&process, "getnewaddress", "[]");
    assert_eq!(
        refused(&process, "signmessage", &format!(r#"[{bech32:?},"hello"]"#)),
        "-3: Address does not refer to key"
    );
    assert_eq!(
        refused(&process, "signmessage", r#"["x","hello"]"#),
        "-5: Invalid address"
    );
    let other = key_io::encode_destination(
        &rbw_keys::Destination::PubKeyHash([1; 20]),
        &params::REGTEST,
    );
    assert_eq!(
        refused(&process, "signmessage", &format!(r#"[{other:?},"hello"]"#)),
        "-4: Private key not available"
    );
}

#[test]
fn rescan() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (_, coinbase) = coin(&fixture, &process, "", 4);
    let (_, newest) = coin(&fixture, &process, "", 0);
    assert_eq!(text(&process, "abortrescan", "[]"), "false");
    process.wallet().unwrap().lock_and(|st, state| {
        state
            .remove_txs(st, &[coinbase.txid(), newest.txid()])
            .unwrap()
            .unwrap();
    });
    assert_eq!(text(&process, "listtransactions", "[]"), "[]");
    assert_eq!(
        text(&process, "rescanblockchain", "[0,3]"),
        r#"{"start_height":0,"stop_height":3}"#
    );
    let list = done(&process, "listtransactions", "[]");
    assert_eq!(len(&list), 1);
    assert_eq!(st(&list, "0.txid"), coinbase.txid().to_string());
    assert_eq!(
        text(&process, "rescanblockchain", "[]"),
        r#"{"start_height":0,"stop_height":6}"#
    );
    assert_eq!(len(&done(&process, "listtransactions", "[]")), 2);
    for (params, error) in [
        ("[-1]", "-8: Invalid start_height"),
        ("[7]", "-8: Invalid start_height"),
        ("[0,7]", "-8: Invalid stop_height"),
        ("[3,2]", "-8: stop_height must be greater than start_height"),
    ] {
        assert_eq!(refused(&process, "rescanblockchain", params), error);
    }
    fixture.chain.prune(1);
    assert_eq!(
        refused(&process, "rescanblockchain", "[0]"),
        "-1: Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height."
    );
    // The node is asked to stop.
    fixture.chain.shutdown.store(true, Ordering::Relaxed);
    assert_eq!(
        refused(&process, "rescanblockchain", "[2]"),
        "-1: Rescan aborted."
    );
}
