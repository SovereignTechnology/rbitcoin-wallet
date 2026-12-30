//! What `core:test/functional/wallet_send.py`, `wallet_sendmany.py`, `wallet_sendall.py`, `wallet_create_tx.py`, `wallet_fallbackfee.py` and
//! `wallet_change_address.py` assert, on a chain that is played.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use rbw_json::Value;
use rbw_keys::transaction::{decode_hex_tx, encode_hex_tx};
use rbw_keys::{OutPoint, Script, Transaction, Txid};
use rbw_psbt::{PartiallySignedTransaction, decode_base64_psbt};

use super::spend_rpc::{
    FALLBACK, assert_fee_amount, fee_at, fee_of, foreign_address, fund, receive, rich, sent,
    value_to, wallet_with, wallet_with_made,
};
use super::{
    COIN, Fixture, NOW, at, call, done, js, json, len, new_address, refused, script_of, st, string,
};
use crate::chain::Chain;
use crate::played::{foreign, out};
use crate::policy::virtual_size_of;
use crate::process::Process;

fn psbt(result: &Value) -> PartiallySignedTransaction {
    decode_base64_psbt(&st(result, "psbt")).unwrap()
}

fn hex(result: &Value) -> Transaction {
    decode_hex_tx(&st(result, "hex"), true, true).unwrap()
}

/// What `send` makes when it pays a coin, without adding it.
fn made(process: &Process, options: &str) -> Transaction {
    let to = foreign_address(9);
    let options =
        format!("[{{{to:?}: 1}}, null, null, null, {{\"add_to_wallet\": false{options}}}]");
    hex(&done(process, "send", &options))
}

/// The fee of a transaction that spends coins of 20.
fn fee_of_made(tx: &Transaction) -> i64 {
    let spent = 20 * COIN * i64::try_from(tx.inputs.len()).unwrap();
    spent - tx.outputs.iter().map(|output| output.value).sum::<i64>()
}

fn trusted(process: &Process) -> i64 {
    let balances = done(process, "getbalances", "[]");
    rbw_coreutil::parse_fixed_point(&js(&balances, "mine.trusted"), 8).unwrap()
}

/// The last of these unspent coins, as an input in JSON.
fn input(unspent: &Value, index: usize) -> String {
    let coin = &unspent.get_values().unwrap()[index];
    format!(
        "{{\"txid\": {:?}, \"vout\": {}}}",
        st(coin, "txid"),
        js(coin, "vout")
    )
}

fn confirm(fixture: &Fixture) {
    let mempool = fixture.chain.mempool();
    fixture.chain.mine(&foreign(1), &mempool);
    fixture.chain.deliver();
}

/// `core:test/functional/wallet_send.py:247-286`.
#[test]
fn send() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN, 20 * COIN, 20 * COIN]);
    let to = foreign_address(9);
    let before = trusted(&process);
    let result = done(&process, "send", &format!("[{{{to:?}: 1}}]"));
    assert_eq!(js(&result, "complete"), "true");
    assert!(at(&result, "psbt").is_null() && at(&result, "hex").is_null());
    let tx = sent(&fixture, &st(&result, "txid"));
    assert_eq!(value_to(&tx, &foreign(9)), Some(COIN));
    assert_eq!(before - trusted(&process), COIN + fee_of_made(&tx));

    // Not added: the whole transaction, signed.
    let before = trusted(&process);
    let result = done(
        &process,
        "send",
        &format!("[{{{to:?}: 1}}, null, null, null, {{\"add_to_wallet\": false}}]"),
    );
    let tx = hex(&result);
    assert_eq!(st(&result, "txid"), tx.txid().to_string());
    assert_eq!(js(&result, "complete"), "true");
    assert!(tx.inputs.iter().all(|input| input.witness.len() == 2));
    assert!(psbt(&result).inputs.iter().all(|input| input.is_signed()));
    assert_eq!(fixture.chain.mempool().len(), 1);
    let result = done(
        &process,
        "send",
        &format!("[{{{to:?}: 1}}, null, null, null, {{\"psbt\": true}}]"),
    );
    assert_eq!(psbt(&result).outputs.len(), 2);
    assert_eq!(fixture.chain.mempool().len(), 1);
    assert_eq!(trusted(&process), before);

    // Data.
    let result = done(&process, "send", r#"[{"data": "23"}]"#);
    let tx = sent(&fixture, &st(&result, "txid"));
    assert_eq!(
        value_to(&tx, &Script::new().op(0x6a).data(&[0x23])),
        Some(0)
    );
    assert_eq!(
        refused(&process, "send", r#"[{"data": "Hello World"}]"#),
        "-8: Data must be hexadecimal string (not 'Hello World')"
    );

    // Not taken: it is kept.
    fixture.chain.refuse("datacarrier");
    let result = done(&process, "send", r#"[{"data": "24"}]"#);
    done(
        &process,
        "gettransaction",
        &format!("[{:?}]", st(&result, "txid")),
    );
    let balances = done(&process, "getbalances", "[]");
    assert!(js(&balances, "mine.nonmempool").starts_with('-'));
}

/// `core:test/functional/wallet_send.py:261-270` and `:288-363`.
#[test]
fn fee_rates_of_send() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN, 20 * COIN, 20 * COIN]);
    for (rate, sat_per_kvb) in [
        ("\"1\"", 1000),
        ("7", 7000),
        ("4.531", 4531),
        ("3", 3000),
        ("2, \"estimate_mode\": \"unset\"", 2000),
    ] {
        let tx = made(&process, &format!(", \"fee_rate\": {rate}"));
        let fee = fee_of_made(&tx);
        assert!(fee >= fee_at(&tx, sat_per_kvb), "{rate}");
        assert!(fee <= fee_at(&tx, sat_per_kvb) + 10, "{rate}");
    }
    // A target and a mode, in both places.
    fixture.chain.policy(|policy| {
        policy.estimate = Some(|target, conservative| {
            Some(1000 * i64::from(target) + if conservative { 500 } else { 0 })
        });
    });
    let economical = made(
        &process,
        ", \"conf_target\": 10, \"estimate_mode\": \"economical\"",
    );
    assert_fee_amount(fee_of_made(&economical), &economical, 10_000);
    let conservative = made(
        &process,
        ", \"conf_target\": 10, \"estimate_mode\": \"conservative\"",
    );
    assert_fee_amount(fee_of_made(&conservative), &conservative, 10_500);
    let to = foreign_address(9);
    let result = done(
        &process,
        "send",
        &format!("[{{{to:?}: 1}}, 10, \"economical\", null, {{\"add_to_wallet\": false}}]"),
    );
    assert_fee_amount(fee_of_made(&hex(&result)), &hex(&result), 10_000);

    let too_low = |rate: &str| {
        format!(
            "-4: Fee rate ({rate} sat/vB) is lower than the minimum fee rate setting (1.000 sat/vB).\nConsider modifying -mintxfee (1.000 sat/vB) or -minrelaytxfee (0.100 sat/vB)."
        )
    };
    let mode = "-8: Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"";
    for (arguments, text) in [
        (
            r#"1, "economical", null, {"conf_target": 1, "estimate_mode": "unset"}"#,
            "-8: Pass conf_target and estimate_mode either as arguments or in the options object, but not both".to_owned(),
        ),
        (
            r#"null, null, 1, {"fee_rate": 1}"#,
            "-8: Pass the fee_rate either as an argument, or in the options object, but not both".to_owned(),
        ),
        (
            r#"6, "conservative", 1, {"feeRate": 0.01}"#,
            "-8: Use fee_rate (sat/vB) instead of feeRate".to_owned(),
        ),
        (
            r#"6, "conservative", 1, {"totalFee": 0.01}"#,
            "-3: Unexpected key totalFee".to_owned(),
        ),
        (
            r#"null, null, null, {"conf_target": 1009, "estimate_mode": "economical"}"#,
            "-8: Invalid conf_target, must be between 1 and 1008".to_owned(),
        ),
        (
            r#"null, null, null, {"conf_target": 0, "estimate_mode": "sat/b"}"#,
            mode.to_owned(),
        ),
        (r#"0.1, "foo""#, mode.to_owned()),
        (
            r#"null, null, null, {"conf_target": "true", "estimate_mode": "economical"}"#,
            "-3: JSON value of type string for field conf_target is not of expected type number".to_owned(),
        ),
        (
            r#"null, null, null, {"conf_target": {"foo": "bar"}, "estimate_mode": "economical"}"#,
            "-3: JSON value of type object for field conf_target is not of expected type number".to_owned(),
        ),
        (r#"null, null, 0.999"#, too_low("0.999")),
        (r#"null, null, null, {"fee_rate": 0}"#, too_low("0.000")),
        (r#"null, null, "0.00000000""#, too_low("0.000")),
        (r#"null, null, "31.999999999999999999999""#, "-3: Invalid amount".to_owned()),
        (r#"null, null, 0.00099999"#, "-3: Invalid amount".to_owned()),
        (r#"null, null, -1"#, "-3: Amount out of range".to_owned()),
        (r#"null, null, true"#, "-3: Amount is not a number or string".to_owned()),
        (
            r#"null, null, null, {"change_address": "not an address"}"#,
            "-5: Change address must be a valid bitcoin address".to_owned(),
        ),
        (
            r#"null, null, null, {"input_weights": [], "inputs": []}"#,
            "-8: Input weights should be specified in inputs rather than in options.".to_owned(),
        ),
        (
            r#"null, null, null, {"minconf": -4}"#,
            "-8: Negative minconf".to_owned(),
        ),
        (
            r#"null, null, null, {"minconf": 400}"#,
            "-4: Insufficient funds".to_owned(),
        ),
    ] {
        assert_eq!(
            refused(&process, "send", &format!("[{{{to:?}: 1}}, {arguments}]")),
            text,
            "{arguments}"
        );
    }
    assert!(fixture.chain.mempool().is_empty());
}

/// `core:test/functional/wallet_send.py:374-454`.
#[test]
fn options_of_send() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN, 20 * COIN, 20 * COIN]);
    let to = foreign_address(9);
    let unspent = done(&process, "listunspent", "[]");
    let one = input(&unspent, 0);
    let pay = |amount: u32, options: &str| {
        format!("[{{{to:?}: {amount}}}, null, null, null, {{{options}}}]")
    };
    // Only what is specified, unless more are allowed.
    let preset = "-4: The preselected coins total amount does not cover the transaction target. Please allow other inputs to be automatically selected or include more coins manually";
    let result = done(
        &process,
        "send",
        &pay(21, "\"inputs\": [], \"add_to_wallet\": false"),
    );
    assert_eq!(js(&result, "complete"), "true");
    for more in ["", ", \"add_inputs\": false"] {
        let options = format!("\"inputs\": [{one}]{more}");
        assert_eq!(refused(&process, "send", &pay(21, &options)), preset);
    }
    let options = format!("\"inputs\": [{one}], \"add_inputs\": true, \"add_to_wallet\": false");
    let tx = hex(&done(&process, "send", &pay(21, &options)));
    assert_eq!(tx.inputs.len(), 2);

    // The change.
    let (change, script) = new_address(&process, "");
    for position in [0, 1] {
        let tx = made(
            &process,
            &format!(", \"change_address\": {change:?}, \"change_position\": {position}"),
        );
        assert_eq!(tx.outputs[position].script_pub_key, script);
    }
    let tx = made(
        &process,
        ", \"change_type\": \"legacy\", \"change_position\": 0",
    );
    assert_eq!(tx.outputs[0].script_pub_key.len(), 25);
    assert_eq!(
        refused(&process, "send", &pay(1, "\"change_position\": 2")),
        "-8: changePosition out of bounds"
    );

    // The lock time, and what is against it.
    let height = u32::try_from(fixture.chain.tip().1).unwrap();
    let tx = made(&process, &format!(", \"locktime\": {}", height + 1));
    assert_eq!(tx.lock_time, height + 1);
    assert_eq!(tx.inputs[0].sequence, 0xffff_fffd);
    let tx = made(&process, ", \"replaceable\": false");
    assert_eq!(tx.inputs[0].sequence, 0xffff_fffe);

    // Locked, and unlocked by selecting it.
    made(
        &process,
        &format!(", \"inputs\": [{one}], \"lock_unspents\": true"),
    );
    assert_eq!(len(&done(&process, "listlockunspent", "[]")), 1);
    assert_eq!(len(&done(&process, "listunspent", "[]")), 2);
    made(&process, &format!(", \"inputs\": [{one}]"));

    let tx = made(&process, ", \"subtract_fee_from_outputs\": [0]");
    assert_eq!(value_to(&tx, &foreign(9)), Some(COIN - fee_of_made(&tx)));
    let tx = made(
        &process,
        &format!(", \"subtract_fee_from_outputs\": [{to:?}]"),
    );
    assert_eq!(value_to(&tx, &foreign(9)), Some(COIN - fee_of_made(&tx)));

    // What others pay is not safe.
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    let (_, script) = new_address(&process, "");
    let theirs = receive(&fixture, &script, 2 * COIN);
    fixture.chain.add_to_mempool(&theirs);
    fixture.chain.deliver();
    assert_eq!(
        refused(&process, "send", &pay(1, "")),
        "-4: Insufficient funds"
    );
    let result = done(&process, "send", &pay(1, "\"include_unsafe\": true"));
    assert_eq!(js(&result, "complete"), "true");
    // So many confirmations.
    confirm(&fixture);
    fixture.mine(2);
    assert_eq!(
        refused(
            &process,
            "send",
            &format!("[{{{to:?}: 0.5}}, null, null, null, {{\"minconf\": 4}}]")
        ),
        "-4: Insufficient funds"
    );
    let result = done(
        &process,
        "send",
        &format!("[{{{to:?}: 0.5}}, null, null, null, {{\"minconf\": 3}}]"),
    );
    assert_eq!(js(&result, "complete"), "true");
}

/// `core:test/functional/wallet_send.py:456-526`: coins that are not the wallet's.
#[test]
fn external_coins() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[10 * COIN]);
    let key = super::key(7);
    // sh(wsh(pkh())).
    let hash = key.pub_key().id().0;
    let inner = Script::new()
        .op(0x76)
        .op(0xa9)
        .data(&hash)
        .op(0x88)
        .op(0xac);
    let witness = Script::new()
        .op(0)
        .data(&rbw_keys::hash::sha256(inner.as_bytes()));
    let script = Script::new()
        .op(0xa9)
        .data(&rbw_keys::hash::hash160(witness.as_bytes()))
        .op(0x87);
    let funding = receive(&fixture, &script, 10 * COIN);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&funding));
    fixture.mine(6);
    let OutPoint { txid, index } = out(&funding, 0);
    let to = foreign_address(9);
    let send = |input: &str, options: &str| {
        format!(
            "[{{{to:?}: 15}}, null, null, null, {{\"inputs\": [{{\"txid\": \"{txid}\", \"vout\": {index}{input}}}], \"add_inputs\": true, \"psbt\": true{options}}}]"
        )
    };
    let short: String = txid.to_string().chars().take(10).collect();
    assert_eq!(
        refused(&process, "send", &send("", "")),
        format!("-4: Not solvable pre-selected input COutPoint({short}, {index})")
    );
    let hex = |bytes: &[u8]| rbw_coreutil::hex_str(bytes);
    let by_parts = format!(
        ", \"solving_data\": {{\"pubkeys\": [{:?}], \"scripts\": [{:?}, {:?}]}}",
        hex(key.pub_key().as_bytes()),
        hex(witness.as_bytes()),
        hex(inner.as_bytes())
    );
    let descriptor = format!(
        "sh(wsh(pkh({})))",
        rbw_keys::key_io::encode_secret(&key, &rbw_keys::params::REGTEST).expose()
    );
    let by_descriptor = format!(
        ", \"solving_data\": {{\"descriptors\": [{:?}]}}",
        super::with_checksum(&descriptor)
    );
    for data in [by_parts, by_descriptor] {
        let result = done(&process, "send", &send("", &data));
        assert_eq!(js(&result, "complete"), "false");
        assert!(at(&result, "txid").is_null() && at(&result, "hex").is_null());
        let psbt = psbt(&result);
        assert_eq!(psbt.inputs.len(), 2);
        // Its own is signed, the other is not.
        for input in &psbt.inputs {
            assert_eq!(input.is_signed(), input.prev_txid != txid);
        }
    }
    // Bad parts (`core:src/wallet/rpc/spend.cpp:599-639`).
    for (data, text) in [
        (
            r#"{"pubkeys": ["not a pubkey"]}"#,
            "-5: Pubkey \"not a pubkey\" must be a hex string",
        ),
        (
            r#"{"pubkeys": ["01"]}"#,
            "-5: Pubkey \"01\" must have a length of either 33 or 65 bytes",
        ),
        (r#"{"scripts": ["nothex"]}"#, "-5: 'nothex' is not hex"),
        (
            r#"{"descriptors": ["not a descriptor"]}"#,
            "-8: Unable to parse descriptor 'not a descriptor': '' is not a valid descriptor function",
        ),
    ] {
        let options = format!(", \"solving_data\": {data}");
        let error = refused(&process, "send", &send("", &options));
        assert!(
            error == text || data.contains("descriptors") && error.starts_with(&text[..49]),
            "{error}"
        );
    }

    // With a weight.
    let result = done(
        &process,
        "send",
        &send(", \"weight\": 500", ", \"fee_rate\": 10"),
    );
    let spent = psbt(&result).unsigned_tx().unwrap();
    let paid: i64 = spent.outputs.iter().map(|output| output.value).sum();
    // Its own input has 272 weight units, the rest 44 and 2.
    let size = (500 + 272 + 4 * (10 + 31 + 31) + 2 + 3) / 4;
    assert_eq!(20 * COIN - paid, size * 10);
}

/// `core:test/functional/wallet_sendmany.py:19-46`.
#[test]
fn sendmany() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN]);
    let [one, two, three] = [11, 12, 13].map(foreign_address);
    let call =
        |subtract: &str| format!("[\"\", {{{one:?}: 1, {two:?}: 1}}, null, null, [{subtract}]]");
    let invalid = "-8: Invalid parameter 'subtract fee from output', ";
    for (subtract, text) in [
        (
            format!("{one:?}, {one:?}, {one:?}"),
            "duplicated position: 0".to_owned(),
        ),
        (
            format!("{three:?}"),
            format!("destination {three} not found in tx outputs"),
        ),
        ("-5".to_owned(), "negative position: -5".to_owned()),
        ("5".to_owned(), "position too large: 5".to_owned()),
        ("false".to_owned(), "invalid value type: bool".to_owned()),
        (format!("0, {one:?}"), "duplicated position: 0".to_owned()),
    ] {
        assert_eq!(
            refused(&process, "sendmany", &call(&subtract)),
            format!("{invalid}{text}")
        );
    }
    let txid = string(&process, "sendmany", &call(&format!("0, {two:?}")));
    let tx = sent(&fixture, &txid);
    let fee = fee_of(&process, &txid);
    // The first pays the odd satoshi.
    let shares = [
        COIN - value_to(&tx, &foreign(11)).unwrap(),
        COIN - value_to(&tx, &foreign(12)).unwrap(),
    ];
    assert_eq!(shares[0] + shares[1], fee);
    assert!((shares[0] - shares[1]).abs() <= 1);

    assert_eq!(
        refused(&process, "sendmany", &format!("[\"x\", {{{one:?}: 1}}]")),
        "-8: Dummy value must be set to \"\""
    );
    assert_eq!(
        refused(&process, "sendmany", r#"["", {}]"#),
        "-6: Transaction must have at least one recipient"
    );
    // The change of the first is confirmed: a coin of an unconfirmed parent with a lower rate makes the wallet pay for
    // the parent too (core:src/wallet/spend.cpp:512-516, :788-800), and the fee is then above the rate.
    confirm(&fixture);
    let verbose = done(
        &process,
        "sendmany",
        &format!("[\"\", {{{one:?}: 1}}, null, \"a comment\", null, null, null, null, 25, true]"),
    );
    // A rate that is given is the user's (core:src/wallet/fees.cpp:40-48).
    assert_eq!(st(&verbose, "fee_reason"), "User Specified Fee");
    let txid = st(&verbose, "txid");
    let tx = sent(&fixture, &txid);
    assert_fee_amount(fee_of(&process, &txid), &tx, 25_000);
    let info = done(&process, "gettransaction", &format!("[{txid:?}]"));
    assert_eq!(st(&info, "comment"), "a comment");
}

/// `core:test/functional/wallet_sendall.py:81-289`.
#[test]
fn sendall() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    let remainder = foreign_address(21);
    let recipient = foreign_address(22);
    let split = foreign_address(23);

    // To one, to two, and something to a third.
    fund(&fixture, &process, &[10 * COIN, 11 * COIN]);
    let result = done(&process, "sendall", &format!("[[{remainder:?}]]"));
    assert_eq!(js(&result, "complete"), "true");
    let txid = st(&result, "txid");
    let tx = sent(&fixture, &txid);
    assert_eq!((tx.inputs.len(), tx.outputs.len()), (2, 1));
    assert_eq!(tx.outputs[0].value + fee_of(&process, &txid), 21 * COIN);
    assert_fee_amount(fee_of(&process, &txid), &tx, 20_000);
    assert_eq!(trusted(&process), 0);
    confirm(&fixture);

    fund(&fixture, &process, &[COIN, 2 * COIN, 3 * COIN, 15 * COIN]);
    let result = done(
        &process,
        "sendall",
        &format!("[[{remainder:?}, {split:?}]]"),
    );
    let tx = sent(&fixture, &st(&result, "txid"));
    let (one, two) = (
        value_to(&tx, &foreign(21)).unwrap(),
        value_to(&tx, &foreign(23)).unwrap(),
    );
    // The first has the odd satoshi.
    assert!(one - two == 0 || one - two == 1);
    confirm(&fixture);

    fund(&fixture, &process, &[8 * COIN, 13 * COIN]);
    let result = done(
        &process,
        "sendall",
        &format!("[[{{{recipient:?}: 5}}, {remainder:?}]]"),
    );
    let txid = st(&result, "txid");
    let tx = sent(&fixture, &txid);
    assert_eq!(value_to(&tx, &foreign(22)), Some(5 * COIN));
    assert_eq!(
        value_to(&tx, &foreign(21)),
        Some(16 * COIN - fee_of(&process, &txid))
    );
    confirm(&fixture);

    fund(&fixture, &process, &[7 * COIN, 14 * COIN]);
    let result = done(
        &process,
        "sendall",
        &format!(
            "[[{{{recipient:?}: 5}}, {remainder:?}], null, null, null, {{\"add_to_wallet\": false}}]"
        ),
    );
    let paid: i64 = hex(&result).outputs.iter().map(|output| output.value).sum();
    let fee = 21 * COIN - paid;
    let amount = |satoshis: i64| format!("{}.{:08}", satoshis / COIN, satoshis % COIN);
    let unspent = done(&process, "listunspent", "[]");
    let one = input(&unspent, 0);
    let (coin, vout) = (st(&unspent, "0.txid"), js(&unspent, "0.vout"));
    for (params, text) in [
        (
            format!("[{{{recipient:?}: 5}}]"),
            "-8: Must provide at least one address without a specified amount".to_owned(),
        ),
        (
            "[]".to_owned(),
            "-8: Must provide at least one address without a specified amount".to_owned(),
        ),
        (
            format!("[{remainder:?}, {remainder:?}]"),
            format!("-8: Invalid parameter, duplicated address: {remainder}"),
        ),
        (
            format!("[{{{recipient:?}: 22}}, {remainder:?}]"),
            "-6: Assigned more value to outputs than available funds.".to_owned(),
        ),
        (
            format!("[{{{recipient:?}: 21}}, {remainder:?}]"),
            "-6: Insufficient funds for fees after creating specified outputs.".to_owned(),
        ),
        (
            format!("[{{{recipient:?}: 0.00000001}}, {remainder:?}]"),
            format!("-8: Specified output amount to {recipient} is below dust threshold."),
        ),
        (
            format!("[{{{recipient:?}: {}}}, {remainder:?}]", amount(21 * COIN - fee)),
            "-6: Dynamically assigned remainder results in dust output.".to_owned(),
        ),
        (
            format!("[{{{recipient:?}: {}}}, {remainder:?}]", amount(21 * COIN - fee - 10)),
            "-6: Dynamically assigned remainder results in dust output.".to_owned(),
        ),
        (
            format!("[{remainder:?}], null, null, 100000"),
            "-4: Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)".to_owned(),
        ),
        (
            format!("[{remainder:?}], null, null, 0.999"),
            "-8: Fee rate (0.999 sat/vB) is lower than the minimum fee rate setting (1.000 sat/vB).\nConsider modifying -mintxfee (1.000 sat/vB) or -minrelaytxfee (0.100 sat/vB).".to_owned(),
        ),
        (
            format!("[{remainder:?}], null, null, null, {{\"inputs\": [{one}], \"send_max\": true}}"),
            "-8: Cannot combine send_max with specific inputs.".to_owned(),
        ),
        (
            format!("[{remainder:?}], null, null, null, {{\"inputs\": [{one}], \"minconf\": 2}}"),
            "-8: Cannot combine minconf or maxconf with specific inputs.".to_owned(),
        ),
        (
            format!("[{remainder:?}], null, null, null, {{\"minconf\": -2}}"),
            "-8: Invalid minconf (minconf cannot be negative): -2".to_owned(),
        ),
        (
            format!("[{remainder:?}], null, null, null, {{\"inputs\": [{{\"txid\": {coin:?}, \"vout\": 1000}}]}}"),
            format!("-8: Input not found. UTXO ({coin}:1000) is not part of wallet."),
        ),
    ] {
        assert_eq!(
            refused(&process, "sendall", &format!("[{params}]")),
            text,
            "{params}"
        );
    }

    // Some of them.
    let only = |index: usize| {
        format!(
            "[[{remainder:?}], null, null, null, {{\"inputs\": [{}]}}]",
            input(&unspent, index)
        )
    };
    let result = done(&process, "sendall", &only(0));
    let tx = sent(&fixture, &st(&result, "txid"));
    assert_eq!((tx.inputs.len(), tx.outputs.len()), (1, 1));
    assert!(trusted(&process) > 0);
    assert_eq!(
        refused(&process, "sendall", &only(0)),
        format!("-8: Input not available. UTXO ({coin}:{vout}) was already spent.")
    );
}

/// `core:test/functional/wallet_sendall.py:167-199` and `:315-396`.
#[test]
fn which_coins_sendall_spends() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    let remainder = foreign_address(21);
    let sweep =
        |rate: &str, options: &str| format!("[[{remainder:?}], null, null, {rate}, {{{options}}}]");
    let nothing = "-6: Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option.";

    // Coins that cost more than they are worth.
    fund(&fixture, &process, &[400, 300]);
    assert_eq!(refused(&process, "sendall", &sweep("300", "")), nothing);
    fund(&fixture, &process, &[COIN]);
    let result = done(&process, "sendall", &sweep("300", "\"send_max\": true"));
    let txid = st(&result, "txid");
    assert_eq!(sent(&fixture, &txid).inputs.len(), 1);
    assert_eq!(trusted(&process), 700);
    confirm(&fixture);

    // By confirmations: now 6 and 3.
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    fund(&fixture, &process, &[17 * COIN]);
    fixture.mine(1);
    fund(&fixture, &process, &[4 * COIN]);
    fixture.mine(2);
    let confirmations = || -> Vec<String> {
        let unspent = done(&process, "listunspent", "[]");
        let mut all: Vec<String> = unspent
            .values()
            .iter()
            .map(|coin| js(coin, "confirmations"))
            .collect();
        all.sort();
        all
    };
    assert_eq!(confirmations(), ["3", "6"]);
    assert_eq!(
        refused(&process, "sendall", &sweep("null", "\"minconf\": 7")),
        nothing
    );
    assert_eq!(
        refused(&process, "sendall", &sweep("null", "\"maxconf\": 1")),
        nothing
    );
    let spent = |options: &str| -> i64 {
        let options = format!("{options}, \"add_to_wallet\": false");
        hex(&done(&process, "sendall", &sweep("300", &options))).outputs[0].value
    };
    assert!(spent("\"maxconf\": 4") < 4 * COIN);
    assert!((16 * COIN..17 * COIN).contains(&spent("\"minconf\": 6")));
    assert!(spent("\"minconf\": 3") > 20 * COIN);

    // Change that is not confirmed, and what others pay when it is asked for.
    string(&process, "sendtoaddress", &format!("[{remainder:?}, 10]"));
    fixture.chain.deliver();
    done(&process, "sendall", &sweep("null", ""));
    fixture.chain.deliver();
    assert_eq!(trusted(&process), 0);
    let (_, script) = new_address(&process, "");
    let theirs = receive(&fixture, &script, 17 * COIN);
    fixture.chain.add_to_mempool(&theirs);
    fixture.chain.deliver();
    assert_eq!(refused(&process, "sendall", &sweep("null", "")), nothing);
    let preset = format!(
        "\"inputs\": [{{\"txid\": \"{}\", \"vout\": 0}}]",
        theirs.txid()
    );
    let result = done(&process, "sendall", &sweep("null", &preset));
    assert_eq!(sent(&fixture, &st(&result, "txid")).inputs.len(), 1);
}

/// `core:test/functional/wallet_sendall.py:398-433`.
#[test]
fn sendall_pays_for_its_ancestors() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    let to = foreign_address(21);
    // Two payments of 17 coins from a coin of 50, at 20 and at 10 satoshis per vbyte.
    let mut paid = Vec::new();
    for rate in [20, 10] {
        let (_, script) = new_address(&process, "");
        let mut parent = receive(&fixture, &script, 17 * COIN);
        parent.outputs[1].value = 33 * COIN - rate * virtual_size_of(&parent);
        fixture.chain.add_to_mempool(&parent);
        fixture.chain.deliver();
        let options = format!(
            "[[{to:?}], null, null, 20, {{\"inputs\": [{{\"txid\": \"{}\", \"vout\": 0}}], \"add_to_wallet\": false, \"lock_unspents\": true}}]",
            parent.txid()
        );
        let tx = hex(&done(&process, "sendall", &options));
        paid.push((tx.outputs[0].value, virtual_size_of(&parent)));
    }
    assert_eq!(paid[0].0 - paid[1].0, 10 * paid[1].1);
    assert_eq!(len(&done(&process, "listlockunspent", "[]")), 2);
}

/// A payment to the wallet of 17 coins, by somebody who pays 10 satoshis per vbyte. The node has it in its mempool; when
/// `confirmed`, the wallet has it in a block.
fn cheap_parent(fixture: &Fixture, process: &Process, confirmed: bool) -> Transaction {
    let (_, script) = new_address(process, "");
    let mut parent = receive(fixture, &script, 17 * COIN);
    parent.outputs[1].value = 33 * COIN - 10 * virtual_size_of(&parent);
    if confirmed {
        fixture
            .chain
            .mine(&foreign(1), std::slice::from_ref(&parent));
        fixture.chain.deliver();
        // From here on the wallet does not hear what the node has.
        fixture.chain.stop_notifications();
    }
    fixture.chain.add_to_mempool(&parent);
    fixture.chain.deliver();
    let known = done(
        process,
        "gettransaction",
        &format!("[\"{}\"]", parent.txid()),
    );
    assert_eq!(js(&known, "confirmations") != "0", confirmed);
    parent
}

/// What `sendall` pays for unconfirmed ancestors counts against `-maxtxfee` like the rest of its fee (WT-460).
#[test]
fn sendall_counts_its_ancestors_against_the_limit() {
    let sweep = |limit: &str, more: &str| {
        let fixture = Fixture::new();
        let process = wallet_with(&fixture, &[FALLBACK, ("-maxtxfee", limit)]);
        let parent = cheap_parent(&fixture, &process, false);
        let params = format!(
            "[[{:?}{more}], null, null, 80, {{\"inputs\": [{{\"txid\": \"{}\", \"vout\": 0}}], \"add_to_wallet\": false}}]",
            foreign_address(21),
            parent.txid()
        );
        call(&process, "sendall", &params)
            .map(|result| 17 * COIN - hex(&result).outputs[0].value)
            .map_err(|error| error.to_string())
    };
    // 80 satoshis for each of its 110 vbytes, and 70 for each of the parent's 113. The limit is between the two, with a
    // second output as well.
    assert_eq!(
        sweep("0.00013", "").unwrap_err(),
        "-4: Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)"
    );
    // What Core refuses is refused with its answer, whatever the fee.
    let too_much = format!(", {{{:?}: 18}}", foreign_address(22));
    assert_eq!(
        sweep("0.00013", &too_much).unwrap_err(),
        "-6: Assigned more value to outputs than available funds."
    );
    let fee = sweep("0.0002", "").unwrap();
    assert!((10_000..=20_000).contains(&fee), "{fee}");
}

/// The node's word on what the ancestors of a coin cost is asked for, and paid, only when the wallet does not have the
/// coin in a block (WT-423).
#[test]
fn a_coin_of_a_block_has_no_ancestors_to_pay_for() {
    let beyond_its_size = |confirmed: bool, named: bool, method: &str| {
        let fixture = Fixture::new();
        let process = wallet_with(&fixture, &[FALLBACK]);
        let parent = cheap_parent(&fixture, &process, confirmed);
        let inputs = if named {
            format!(
                ", \"inputs\": [{{\"txid\": \"{}\", \"vout\": 0}}]",
                parent.txid()
            )
        } else {
            String::new()
        };
        let tx = if method == "sendall" {
            let to = foreign_address(21);
            let params =
                format!("[[{to:?}], null, null, 80, {{\"add_to_wallet\": false{inputs}}}]");
            hex(&done(&process, method, &params))
        } else {
            made(&process, &format!(", \"fee_rate\": 80{inputs}"))
        };
        assert_eq!(tx.inputs.len(), 1);
        let paid = 17 * COIN - tx.outputs.iter().map(|output| output.value).sum::<i64>();
        paid - fee_at(&tx, 80_000)
    };
    for method in ["send", "sendall"] {
        for named in [false, true] {
            // A signature is sized before it is made, and can be two vbytes shorter.
            let beyond = beyond_its_size(true, named, method);
            assert!((0..=160).contains(&beyond), "{method} {named}: {beyond}");
        }
        let beyond = beyond_its_size(false, true, method);
        assert!(
            (70 * 113..=70 * 113 + 160).contains(&beyond),
            "{method}: {beyond}"
        );
    }
}

/// `core:test/functional/wallet_create_tx.py:40-51` and `core:test/functional/wallet_sendall.py:435-455`: the lock time against fee sniping.
#[test]
fn anti_fee_sniping() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[COIN, COIN, COIN, COIN]);
    fixture.mine(10);
    let to = foreign_address(9);
    let height = u32::try_from(fixture.chain.tip().1).unwrap();
    let send = || {
        let txid = string(&process, "sendtoaddress", &format!("[{to:?}, 0.1]"));
        sent(&fixture, &txid).lock_time
    };
    // The last block is more than eight hours old.
    fixture.host.now.store(NOW + 60_000, Ordering::Relaxed);
    assert_eq!(send(), 0);
    fixture.host.now.store(NOW, Ordering::Relaxed);
    let recent = send();
    assert!(0 < recent && recent <= height && recent + 100 > height);

    let unspent = done(&process, "listunspent", "[]");
    let sweep = |options: &str| -> u32 {
        let options =
            format!("[[{to:?}], null, null, null, {{\"add_to_wallet\": false, {options}}}]");
        hex(&done(&process, "sendall", &options)).lock_time
    };
    let found = sweep("\"replaceable\": false");
    assert!(found <= height && found + 100 > height);
    assert_eq!(sweep("\"locktime\": 0"), 0);
    // One final input among others, which signal replaceability as the wallet's default asks: with the final one alone,
    // Core refuses the default (core:src/rpc/rawtransaction_util.cpp:181).
    let last = input(&unspent, 0).replace('}', ", \"sequence\": 4294967295}");
    let other = input(&unspent, 1);
    assert_eq!(sweep(&format!("\"inputs\": [{last}, {other}]")), 0);
}

/// `core:test/functional/wallet_create_tx.py:53-86`.
#[test]
fn what_is_too_much() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK, ("-mintxfee", "0.01")]);
    fund(&fixture, &process, &[20 * COIN]);
    let scripts: Vec<Script> = (0..400u32)
        .map(|n| {
            let mut hash = [7; 20];
            hash[..4].copy_from_slice(&n.to_le_bytes());
            Script::new().op(0).data(&hash)
        })
        .collect();
    let outputs: Vec<String> = scripts
        .iter()
        .map(|script| {
            let (_, destination) = rbw_keys::extract_destination(script);
            let address =
                rbw_keys::key_io::encode_destination(&destination, &rbw_keys::params::REGTEST);
            format!("{address:?}: 0.000025")
        })
        .collect();
    let raw = {
        let outputs: Vec<(i64, Script)> = scripts
            .iter()
            .map(|script| (2500, script.clone()))
            .collect();
        encode_hex_tx(&crate::played::tx(&[], &outputs))
    };
    let exceeds = "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)";
    let check = |process: &Process, rate: &str, options: &str| {
        assert_eq!(
            refused(
                process,
                "sendmany",
                &format!(
                    "[\"\", {{{}}}, null, null, null, null, null, null, {rate}]",
                    outputs.join(",")
                )
            ),
            format!("-6: {exceeds}")
        );
        assert_eq!(
            refused(
                process,
                "fundrawtransaction",
                &format!("[{raw:?}, {{{options}}}]")
            ),
            format!("-4: {exceeds}")
        );
    };
    check(&process, "null", "");

    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN]);
    check(&process, "1000", "\"fee_rate\": 1000");
}

/// `core:test/functional/wallet_create_tx.py:88-111`.
#[test]
fn too_long_mempool_chain() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    let (_, script) = new_address(&process, "");
    let parent = receive(&fixture, &script, 25 * COIN);
    fixture.chain.add_to_mempool(&parent);
    fixture.chain.deliver();
    let mut last = out(&parent, 0);
    for n in 1..25 {
        let (to, _) = new_address(&process, "");
        let result = done(
            &process,
            "send",
            &format!(
                "[[{{{to:?}: {}}}], null, null, null, {{\"change_position\": 0, \"add_inputs\": false, \"inputs\": [{{\"txid\": \"{}\", \"vout\": {}}}]}}]",
                25 - n,
                last.txid,
                last.index
            ),
        );
        fixture.chain.deliver();
        last = OutPoint {
            txid: Txid::from_hex(&st(&result, "txid")).unwrap(),
            index: 1,
        };
        assert_eq!(fixture.chain.is_in_mempool(&last.txid), Ok(true));
    }
    let (to, _) = new_address(&process, "");
    assert_eq!(
        refused(
            &process,
            "send",
            &format!(
                "[[{{{to:?}: 0.3}}], null, null, null, {{\"minconf\": 0, \"include_unsafe\": true, \"add_inputs\": true}}]"
            )
        ),
        "-4: Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool"
    );
}

/// `core:test/functional/wallet_send.py:531-559`.
#[test]
fn weight_limits() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    // One address, as 1472 of them take long.
    let script = script_of(
        &process,
        &string(&process, "getnewaddress", r#"["", "legacy"]"#),
    );
    let coinbase = fixture.chain.mine(&foreign(2), &[]);
    let outputs: Vec<(i64, Script)> = (0..1472).map(|_| (COIN / 10, script.clone())).collect();
    let funding = crate::played::tx(&[out(&coinbase, 0)], &outputs);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&funding));
    fixture.chain.deliver();
    let inputs = |count: u32| -> String {
        let all: Vec<String> = (0..count)
            .map(|index| format!("{{\"txid\": \"{}\", \"vout\": {index}}}", funding.txid()))
            .collect();
        all.join(",")
    };
    let to = foreign_address(9);
    let send = |options: &str| {
        refused(
            &process,
            "send",
            &format!("[[{{{to:?}: 147.1}}], null, null, null, {{{options}}}]"),
        )
    };
    assert_eq!(
        send(&format!(
            "\"inputs\": [{}], \"add_inputs\": false",
            inputs(1472)
        )),
        "-4: Transaction too large"
    );
    assert_eq!(
        send(""),
        "-4: The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating your wallet's UTXOs"
    );
    assert_eq!(
        send(&format!(
            "\"inputs\": [{}], \"add_inputs\": true",
            inputs(1000)
        )),
        "-4: The combination of the pre-selected inputs and the wallet automatic inputs selection exceeds the transaction maximum weight. Please try sending a smaller amount or manually consolidating your wallet's UTXOs"
    );
    assert_eq!(
        refused(&process, "sendall", &format!("[[{to:?}]]")),
        "-4: Transaction too large."
    );
}

/// `core:test/functional/wallet_fallbackfee.py:24-72`.
#[test]
fn fallback_fee() {
    for (options, works) in [
        (vec![], false),
        (vec![("-fallbackfee", "0")], false),
        (vec![("-fallbackfee", "0.01")], true),
        (vec![("-fallbackfee", "0.01000001")], true),
    ] {
        let fixture = Fixture::new();
        let (process, made) = wallet_with_made(&fixture, &options);
        // Core warns of the option for each wallet it makes or loads (core:src/wallet/wallet.cpp:3059-3067), among the
        // wallet's warnings.
        let warned = json(&made).contains("-fallbackfee is set very high! This is the transaction fee you may pay when fee estimates are not available.");
        assert_eq!(
            warned,
            options == [("-fallbackfee", "0.01000001")],
            "{}",
            json(&made)
        );
        fund(&fixture, &process, &[20 * COIN, 20 * COIN]);
        let to = foreign_address(9);
        let raw = encode_hex_tx(&crate::played::tx(&[], &[(COIN, foreign(9))]));
        let calls = [
            (
                "sendtoaddress",
                -6,
                format!("[{to:?}, 1, null, null, null, null, null, null, null, null, true]"),
            ),
            ("fundrawtransaction", -4, format!("[{raw:?}]")),
            (
                "sendmany",
                -6,
                format!("[\"\", {{{to:?}: 1}}, null, null, null, null, null, null, null, true]"),
            ),
        ];
        for (method, code, params) in calls {
            if works {
                let result = done(&process, method, &params);
                if method != "fundrawtransaction" {
                    assert_eq!(st(&result, "fee_reason"), "Fallback fee");
                }
            } else {
                assert_eq!(
                    refused(&process, method, &params),
                    format!(
                        "{code}: Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee."
                    )
                );
            }
        }
    }
}

/// `core:test/functional/wallet_change_address.py:48-102`.
#[test]
fn change_addresses() {
    for avoid in [false, true] {
        let mut options = vec![FALLBACK, ("-discardfee", "1")];
        if avoid {
            options.push(("-avoidpartialspends", "1"));
        }
        // Each transaction takes one address for its change, whatever it tries.
        let fixture = Fixture::new();
        let process = wallet_with(&fixture, &options);
        fund(
            &fixture,
            &process,
            &[COIN, COIN, COIN, COIN / 2, COIN / 2, COIN / 2],
        );
        let to = foreign_address(9);
        for expected in 0..8 {
            let txid = string(&process, "sendtoaddress", &format!("[{to:?}, 0.2]"));
            fixture.chain.deliver();
            let tx = sent(&fixture, &txid);
            let change = tx
                .outputs
                .iter()
                .find(|output| output.script_pub_key != foreign(9))
                .unwrap();
            let (_, destination) = rbw_keys::extract_destination(&change.script_pub_key);
            let address =
                rbw_keys::key_io::encode_destination(&destination, &rbw_keys::params::REGTEST);
            let info = done(&process, "getaddressinfo", &format!("[{address:?}]"));
            assert_eq!(js(&info, "ischange"), "true");
            assert!(st(&info, "hdkeypath").ends_with(&format!("/1/{expected}")));
        }

        // The place of the change is the caller's, also in the second attempt.
        let fixture = Fixture::new();
        let process = wallet_with(&fixture, &options);
        let (_, script) = new_address(&process, "");
        let txs = [
            receive(&fixture, &script, 3 * COIN),
            receive(&fixture, &script, COIN / 10),
        ];
        fixture.chain.mine(&foreign(1), &txs);
        fixture.chain.deliver();
        let [one, two, three] = [11, 12, 13].map(foreign_address);
        let result = done(
            &process,
            "send",
            &format!(
                "[{{{one:?}: \"1.0\", {two:?}: \"1.0\", {three:?}: \"0.9999\"}}, null, null, null, {{\"change_position\": 0}}]"
            ),
        );
        let tx = sent(&fixture, &st(&result, "txid"));
        let paid: BTreeSet<Script> = [11, 12, 13].map(foreign).into_iter().collect();
        assert!(!paid.contains(&tx.outputs[0].script_pub_key));
        assert_eq!(tx.outputs.len(), 4);
    }
}

/// The wallet's own transactions have Core's version (`core:test/functional/wallet_create_tx.py:113-129`).
#[test]
fn version_of_transactions() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN]);
    let mut versions = BTreeSet::new();
    versions.insert(made(&process, "").version);
    assert_eq!(versions, BTreeSet::from([2]));
    // `version` is an argument of `send` of its own, after the options (core:src/wallet/rpc/spend.cpp:1241).
    let to = foreign_address(9);
    let with_version = |version: u32| {
        format!("[{{{to:?}: 1}}, null, null, null, {{\"add_to_wallet\": false}}, {version}]")
    };
    assert_eq!(hex(&done(&process, "send", &with_version(3))).version, 3);
    assert_eq!(
        refused(&process, "send", &with_version(4)),
        "-8: Invalid parameter, version out of range(1~3)"
    );
}
