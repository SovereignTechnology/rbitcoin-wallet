//! What `core:test/functional/wallet_fundrawtransaction.py`, `wallet_spend_unconfirmed.py` and `wallet_v3_txs.py` assert, on a chain that is
//! played.

use rbw_coinselect::FeeRate;
use rbw_json::Value;
use rbw_keys::transaction::{decode_hex_tx, encode_hex_tx};
use rbw_keys::{OutPoint, Script, Transaction, TxOut, Txid};
use rbw_psbt::decode_base64_psbt;
use rbw_sign::transaction_weight;

use super::spend_rpc::{
    FALLBACK, fee_of, foreign_address, fund, receive, rich, sent, value_to, wallet_with,
};
use super::{COIN, Fixture, at, done, js, key, len, new_address, refused, st, string};
use crate::played::{foreign, out, tx};
use crate::policy::{int, virtual_size_of};
use crate::process::Process;

const PRESET: &str = "-4: The preselected coins total amount does not cover the transaction target. Please allow other inputs to be automatically selected or include more coins manually";
const TOO_HEAVY: &str = "-4: The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating your wallet's UTXOs";
const NOT_ENOUGH: &str = "-4: Insufficient funds";

/// A raw transaction.
fn raw(version: u32, inputs: &[OutPoint], outputs: &[(i64, Script)]) -> String {
    let mut tx = tx(inputs, outputs);
    tx.version = version;
    encode_hex_tx(&tx)
}

fn arguments(raw: &str, options: &str) -> String {
    format!("[{raw:?}, {{{options}}}]")
}

/// What `fundrawtransaction` makes of it.
struct Funded {
    tx: Transaction,
    fee: i64,
    change: i64,
}

fn funded(process: &Process, raw: &str, options: &str) -> Funded {
    let result = done(process, "fundrawtransaction", &arguments(raw, options));
    Funded {
        tx: decode_hex_tx(&st(&result, "hex"), true, true).unwrap(),
        fee: rbw_coreutil::parse_fixed_point(&js(&result, "fee"), 8).unwrap(),
        change: js(&result, "changepos").parse().unwrap(),
    }
}

fn not_funded(process: &Process, raw: &str, options: &str) -> String {
    refused(process, "fundrawtransaction", &arguments(raw, options))
}

/// The coins that a process can spend.
fn unspent(process: &Process, min_depth: u32) -> Vec<(OutPoint, i64)> {
    let list = done(process, "listunspent", &format!("[{min_depth}]"));
    let coins = list.get_values().unwrap();
    coins
        .iter()
        .map(|coin| {
            let outpoint = OutPoint {
                txid: Txid::from_hex(&st(coin, "txid")).unwrap(),
                index: js(coin, "vout").parse().unwrap(),
            };
            let amount = rbw_coreutil::parse_fixed_point(&js(coin, "amount"), 8).unwrap();
            (outpoint, amount)
        })
        .collect()
}

fn coin_of(process: &Process, value: i64) -> OutPoint {
    let coins = unspent(process, 1);
    coins.iter().find(|coin| coin.1 == value).unwrap().0
}

fn confirm(fixture: &Fixture) {
    let mempool = fixture.chain.mempool();
    fixture.chain.mine(&foreign(1), &mempool);
    fixture.chain.deliver();
}

fn spends(tx: &Transaction, outpoint: &OutPoint) -> bool {
    tx.inputs.iter().any(|input| input.prevout == *outpoint)
}

fn paid(tx: &Transaction) -> i64 {
    tx.outputs.iter().map(|output| output.value).sum()
}

/// `core:test/functional/wallet_fundrawtransaction.py:215-441`.
#[test]
fn fundrawtransaction() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[3 * COIN / 2, COIN, 5 * COIN]);
    let to = |value: i64| [(value, foreign(9))];

    // One input, two, two outputs.
    let one = funded(&process, &raw(2, &[], &to(COIN)), "\"fee_rate\": 1");
    assert!(!one.tx.inputs.is_empty());
    assert!(
        one.tx
            .inputs
            .iter()
            .all(|input| input.script_sig.is_empty())
    );
    let outputs = [(26 * COIN / 10, foreign(9)), (25 * COIN / 10, foreign(8))];
    let two = funded(&process, &raw(2, &[], &outputs), "\"fee_rate\": 1");
    assert_eq!(value_to(&two.tx, &foreign(9)), Some(26 * COIN / 10));
    assert_eq!(value_to(&two.tx, &foreign(8)), Some(25 * COIN / 10));

    // A coin that is enough, with change and without.
    let five = coin_of(&process, 5 * COIN);
    let with = funded(&process, &raw(2, &[five], &to(COIN)), "\"fee_rate\": 1");
    assert_eq!(with.fee + paid(&with.tx), 5 * COIN);
    assert!(with.change >= 0);
    let exact = 5 * COIN - with.fee - 200;
    let without = funded(&process, &raw(2, &[five], &to(exact)), "\"fee_rate\": 1");
    assert_eq!(without.change, -1);
    assert_eq!(without.fee + paid(&without.tx), 5 * COIN);

    // Options.
    let four = raw(2, &[five], &to(4 * COIN));
    let (change, script) = new_address(&process, "");
    for (params, text) in [
        (
            format!("[{four:?}, true]"),
            // core:test/functional/wallet_fundrawtransaction.py:298 matches the end of this.
            "-3: Wrong type passed:\n{\n    \"Position 2 (options)\": \"JSON value of type bool is not of expected type object\"\n}",
        ),
        (
            arguments(&four, r#""foo": "bar""#),
            "-3: Unexpected key foo",
        ),
        (
            arguments(&four, r#""reserveChangeKey": true"#),
            "-3: Unexpected key reserveChangeKey",
        ),
        (
            arguments(&four, r#""changeAddress": "foobar""#),
            "-5: Change address must be a valid bitcoin address",
        ),
        (
            arguments(&four, r#""changePosition": 2"#),
            "-8: changePosition out of bounds",
        ),
        (
            arguments(&four, r#""change_type": """#),
            "-5: Unknown change type ''",
        ),
        (
            arguments(&four, r#""change_type": null"#),
            "-3: JSON value of type null is not of expected type string",
        ),
        (
            arguments(
                &four,
                &format!("\"changeAddress\": {change:?}, \"change_type\": \"legacy\""),
            ),
            "-8: Cannot specify both change address and address type options",
        ),
        ("[\"00\"]".to_owned(), "-22: TX decode failed"),
    ] {
        assert_eq!(
            refused(&process, "fundrawtransaction", &params),
            text,
            "{params}"
        );
    }
    assert_eq!(
        not_funded(&process, &raw(2, &[], &[]), ""),
        "-8: TX must have at least one output"
    );
    let placed = funded(
        &process,
        &four,
        &format!("\"changeAddress\": {change:?}, \"changePosition\": 0, \"fee_rate\": 1"),
    );
    assert_eq!(placed.tx.outputs[0].script_pub_key, script);
    let typed = funded(
        &process,
        &four,
        "\"change_type\": \"bech32\", \"fee_rate\": 1",
    );
    let index = usize::try_from(typed.change).unwrap();
    assert_eq!(typed.tx.outputs[index].script_pub_key.len(), 22);

    // Coins that are not enough, and what scripts they have.
    let coin = coin_of(&process, COIN);
    let mut partial = tx(&[coin], &to(COIN));
    partial.inputs[0].script_sig = Script::from(vec![0]);
    let partial = encode_hex_tx(&partial);
    assert_eq!(
        not_funded(&process, &partial, "\"add_inputs\": false"),
        PRESET
    );
    let more = funded(&process, &partial, "\"fee_rate\": 1");
    assert!(spends(&more.tx, &coin) && more.tx.inputs.len() > 1);
    let kept = more
        .tx
        .inputs
        .iter()
        .find(|input| input.prevout == coin)
        .unwrap();
    assert_eq!(kept.script_sig.as_bytes(), [0]);
    assert_eq!(more.tx.outputs.len(), 2);
    let outputs = [(6 * COIN, foreign(9)), (COIN, foreign(8))];
    let both = raw(2, &[coin, five], &outputs);
    assert_eq!(not_funded(&process, &both, "\"add_inputs\": false"), PRESET);
    let both = funded(&process, &both, "\"add_inputs\": true, \"fee_rate\": 1");
    assert!(spends(&both.tx, &coin) && spends(&both.tx, &five));
    assert_eq!(both.tx.outputs.len(), 3);

    // A coin that is nowhere.
    let nowhere = OutPoint {
        txid: Txid::from_hex("1c7f966dab21119bac53213a2bc7532bff1fa844c124fd750a7d0b1332440bd1")
            .unwrap(),
        index: 0,
    };
    assert_eq!(
        not_funded(&process, &raw(2, &[nowhere], &to(COIN)), ""),
        "-4: Unable to find UTXO for external input"
    );

    // Locked afterwards.
    funded(&process, &four, "\"lockUnspents\": true");
    assert_eq!(len(&done(&process, "listlockunspent", "[]")), 1);
    assert_eq!(unspent(&process, 1).len(), 2);
}

/// `test_duplicate_outputs` (`core:test/functional/wallet_fundrawtransaction.py:160-185`).
#[test]
fn duplicate_outputs() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[5 * COIN]);
    let raw = raw(2, &[], &[(COIN, foreign(9)), (COIN, foreign(9))]);
    let plain = funded(&process, &raw, "\"fee_rate\": 1");
    let values: Vec<i64> = plain
        .tx
        .outputs
        .iter()
        .filter(|output| output.script_pub_key == foreign(9))
        .map(|output| output.value)
        .collect();
    assert_eq!(values, [COIN, COIN]);
    let shared = funded(
        &process,
        &raw,
        "\"fee_rate\": 1, \"subtractFeeFromOutputs\": [0, 1]",
    );
    let values: Vec<i64> = shared
        .tx
        .outputs
        .iter()
        .filter(|output| output.script_pub_key == foreign(9))
        .map(|output| output.value)
        .collect();
    assert_eq!(2 * COIN - values.iter().sum::<i64>(), shared.fee);
}

/// `test_option_feerate` (`core:test/functional/wallet_fundrawtransaction.py:804-890`).
#[test]
fn option_feerate() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN]);
    let raw = raw(2, &[], &[(COIN, foreign(9))]);
    for (options, rate) in [
        ("\"fee_rate\": 1", 1000),
        ("\"fee_rate\": \"2\"", 2000),
        ("\"feeRate\": 0.00002", 2000),
        ("\"feeRate\": \"0.0001\"", 10_000),
        ("\"fee_rate\": 10000", 10_000_000),
        // No minimum here.
        ("\"fee_rate\": 0.999", 999),
        ("\"feeRate\": 0.00000999", 999),
        ("\"fee_rate\": 0", 0),
        ("\"feeRate\": \"0.000\"", 0),
        // The fallback fee.
        ("", 20_000),
    ] {
        // The size of the transaction when it is signed.
        let result = funded(&process, &raw, options);
        assert_eq!(
            result.fee,
            FeeRate::from_sat_per_kvb(rate).fee(141),
            "{options}"
        );
    }
    let mode = "-8: Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"";
    for (options, text) in [
        (
            r#""estimate_mode": 42, "conf_target": 0.1"#,
            "-3: JSON value of type number for field estimate_mode is not of expected type string",
        ),
        (r#""estimate_mode": "", "conf_target": 0.1"#, mode),
        (r#""estimate_mode": "foo", "conf_target": 0.1"#, mode),
        (
            r#""estimate_mode": "unset", "conf_target": """#,
            "-3: JSON value of type string for field conf_target is not of expected type number",
        ),
        (
            r#""estimate_mode": "economical", "conf_target": -1"#,
            "-8: Invalid conf_target, must be between 1 and 1008",
        ),
        (
            r#""fee_rate": 100000"#,
            "-4: Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
        ),
        (
            r#""feeRate": 1.000"#,
            "-4: Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
        ),
        (r#""fee_rate": -1"#, "-3: Amount out of range"),
        (r#""feeRate": -1"#, "-3: Amount out of range"),
        (
            r#""feeRate": {"foo": "bar"}"#,
            "-3: Amount is not a number or string",
        ),
        (r#""feeRate": 1e-09"#, "-3: Invalid amount"),
        (r#""fee_rate": 31.99999999"#, "-3: Invalid amount"),
        (
            r#""fee_rate": 0.1, "feeRate": 0.1"#,
            "-8: Cannot specify both fee_rate (sat/vB) and feeRate (BTC/kvB)",
        ),
        (
            r#""estimate_mode": "economical", "feeRate": 0.1"#,
            "-8: Cannot specify both estimate_mode and feeRate",
        ),
        (
            r#""feeRate": 1, "conf_target": 1"#,
            "-8: Cannot specify both conf_target and feeRate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
        ),
        (
            r#""fee_rate": 1, "conf_target": 1"#,
            "-8: Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
        ),
        (
            r#""fee_rate": 1, "estimate_mode": "economical""#,
            "-8: Cannot specify both estimate_mode and fee_rate",
        ),
    ] {
        assert_eq!(not_funded(&process, &raw, options), text, "{options}");
    }
}

/// `test_option_subtract_fee_from_outputs` and `test_address_reuse` (`core:test/functional/wallet_fundrawtransaction.py:892-995`).
#[test]
fn subtract_fee_from_outputs() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN]);
    let raw_one = raw(2, &[], &[(COIN, foreign(9))]);
    let results = [
        "\"fee_rate\": 1",
        "\"fee_rate\": 1, \"subtractFeeFromOutputs\": []",
        "\"fee_rate\": 1, \"subtractFeeFromOutputs\": [0]",
        "\"feeRate\": 0.00002",
        "\"feeRate\": 0.00002, \"subtractFeeFromOutputs\": [0]",
    ]
    .map(|options| {
        let result = funded(&process, &raw_one, options);
        let output = value_to(&result.tx, &foreign(9)).unwrap();
        let change = paid(&result.tx) - output;
        (result.fee, output, change)
    });
    let [a, b, c, d, e] = results;
    assert!(a.0 == b.0 && b.0 == c.0 && d.0 == e.0);
    assert!(a.1 == b.1 && a.2 == b.2);
    assert_eq!(a.1, c.1 + c.0);
    assert_eq!(a.2 + a.0, c.2);
    assert_eq!(d.1, e.1 + e.0);
    assert_eq!(d.2 + d.0, e.2);

    let amounts = [10, 11, 12, 13].map(|tenths| tenths * COIN / 10);
    let outputs: Vec<(i64, Script)> = (11..)
        .map(foreign)
        .zip(amounts)
        .map(|(s, v)| (v, s))
        .collect();
    let raw_four = raw(2, &[], &outputs);
    let plain = funded(&process, &raw_four, "");
    let shared = funded(&process, &raw_four, "\"subtractFeeFromOutputs\": [0, 2, 3]");
    let share: Vec<i64> = outputs
        .iter()
        .map(|(value, script)| value - value_to(&shared.tx, script).unwrap())
        .collect();
    assert_eq!(share[1], 0);
    assert!(share[2] > 0 && share[2] == share[3]);
    assert!(share[0] >= share[2] && share[0] <= share[2] + 2);
    assert_eq!(plain.fee, shared.fee);
    assert_eq!(share.iter().sum::<i64>(), shared.fee);
    let invalid = "-8: Invalid parameter 'subtract fee from output', ";
    for (positions, text) in [
        ("[4]", "position too large: 4"),
        ("[-1]", "negative position: -1"),
        ("[0, 0]", "duplicated position: 0"),
    ] {
        assert_eq!(
            not_funded(
                &process,
                &raw_four,
                &format!("\"subtractFeeFromOutputs\": {positions}")
            ),
            format!("{invalid}{text}")
        );
    }

    // The address of the change is not given again.
    let change = usize::try_from(plain.change).unwrap();
    let script = &plain.tx.outputs[change].script_pub_key;
    let next = string(&process, "getrawchangeaddress", "[]");
    assert_ne!(super::script_of(&process, &next), *script);
}

/// `test_external_inputs` (`core:test/functional/wallet_fundrawtransaction.py:1032-1113`).
#[test]
fn external_inputs() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[10 * COIN]);
    // sh(pkh()).
    let key = key(7);
    let inner = Script::new()
        .op(0x76)
        .op(0xa9)
        .data(&key.pub_key().id().0)
        .op(0x88)
        .op(0xac);
    let script = Script::new()
        .op(0xa9)
        .data(&rbw_keys::hash::hash160(inner.as_bytes()))
        .op(0x87);
    let funding = receive(&fixture, &script, 10 * COIN);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&funding));
    fixture.mine(6);
    let coin = out(&funding, 0);
    let raw = raw(2, &[coin], &[(5 * COIN, foreign(9))]);
    let short: String = coin.txid.to_string().chars().take(10).collect();
    let weight = |fields: &str| {
        format!(
            "\"input_weights\": [{{\"txid\": \"{}\"{fields}}}]",
            coin.txid
        )
    };
    let of = |weight: &str| format!(", \"vout\": {}, \"weight\": {weight}", coin.index);
    for (options, text) in [
        (
            String::new(),
            format!(
                "-4: Not solvable pre-selected input COutPoint({short}, {})",
                coin.index
            ),
        ),
        (
            r#""solving_data": {"pubkeys": ["not a pubkey"]}"#.to_owned(),
            "-5: Pubkey \"not a pubkey\" must be a hex string".to_owned(),
        ),
        (
            r#""solving_data": {"pubkeys": ["01234567890a0b0c0d0e0f"]}"#.to_owned(),
            "-5: Pubkey \"01234567890a0b0c0d0e0f\" must have a length of either 33 or 65 bytes"
                .to_owned(),
        ),
        (
            r#""solving_data": {"scripts": ["not a script"]}"#.to_owned(),
            "-5: 'not a script' is not hex".to_owned(),
        ),
        (
            weight(""),
            "-8: Invalid parameter, missing vout key".to_owned(),
        ),
        (
            weight(", \"vout\": -1"),
            "-8: Invalid parameter, vout cannot be negative".to_owned(),
        ),
        (
            weight(&format!(", \"vout\": {}", coin.index)),
            "-8: Invalid parameter, missing weight key".to_owned(),
        ),
        (
            weight(&of("164")),
            "-8: Invalid parameter, weight cannot be less than 165 (41 bytes (size of outpoint + sequence + empty scriptSig) * 4 (witness scaling factor)) + 1 (empty witness)".to_owned(),
        ),
        (
            weight(&of("-1")),
            "-8: Invalid parameter, weight cannot be less than 165 (41 bytes (size of outpoint + sequence + empty scriptSig) * 4 (witness scaling factor)) + 1 (empty witness)".to_owned(),
        ),
        (
            weight(&of("400001")),
            "-8: Invalid parameter, weight cannot be greater than the maximum standard tx weight of 400000".to_owned(),
        ),
    ] {
        assert_eq!(not_funded(&process, &raw, &options), text, "{options}");
    }
    let error = not_funded(
        &process,
        &raw,
        r#""solving_data": {"descriptors": ["not a descriptor"]}"#,
    );
    assert!(error.starts_with("-8: Unable to parse descriptor 'not a descriptor'"));

    let hex = |bytes: &[u8]| rbw_coreutil::hex_str(bytes);
    let parts = format!(
        "\"fee_rate\": 2, \"solving_data\": {{\"pubkeys\": [{:?}], \"scripts\": [{:?}]}}",
        hex(key.pub_key().as_bytes()),
        hex(inner.as_bytes())
    );
    let descriptor = format!(
        "\"solving_data\": {{\"descriptors\": [{:?}]}}",
        super::with_checksum(&format!("sh(pkh({}))", hex(key.pub_key().as_bytes())))
    );
    let solved = funded(&process, &raw, &parts);
    let by_descriptor = funded(&process, &raw, &format!("\"fee_rate\": 2, {descriptor}"));
    assert_eq!(solved.fee, by_descriptor.fee);
    assert!(solved.change >= 0);
    // A signature, a key, the script: 1 + 72 + 1 + 33 + 1 + 25, and the length.
    let input = 4 * (41 + 133);
    let rest = transaction_weight(&by_descriptor.tx) - 4 * 41;
    assert_eq!(
        solved.fee,
        FeeRate::from_sat_per_kvb(2000).fee(int((rest + input + 3) / 4))
    );

    let given = |weight_: i64, rate: i64, more: &str| {
        funded(
            &process,
            &raw,
            &format!(
                "{}, \"fee_rate\": {rate}{more}",
                weight(&of(&weight_.to_string()))
            ),
        )
    };
    assert_eq!(given(input, 2, "").fee, solved.fee);
    assert!(given(input / 2, 2, "").fee < solved.fee);
    let high = given(input * 2, 2, "");
    assert!(high.fee > solved.fee);
    assert_eq!(
        given(input * 2, 2, &format!(", {descriptor}")).fee,
        high.fee
    );
    let high = given(input * 2, 10, "");
    let size = (transaction_weight(&high.tx) + input * 2 - 4 * 41 + 3) / 4;
    assert_eq!(high.fee, size * 10);
    given(255, 2, "");
    given(65539, 2, "");
}

/// `spec/03b` WT-411: the value of an external input is that of the transaction that made it, whatever the node says, and
/// one whose transaction the node does not give is not found.
#[test]
fn an_external_input_the_node_misstates() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[10 * COIN]);
    // sh(pkh()), as in `external_inputs`.
    let key = key(7);
    let inner = Script::new()
        .op(0x76)
        .op(0xa9)
        .data(&key.pub_key().id().0)
        .op(0x88)
        .op(0xac);
    let script = Script::new()
        .op(0xa9)
        .data(&rbw_keys::hash::hash160(inner.as_bytes()))
        .op(0x87);
    let funding = receive(&fixture, &script, 10 * COIN);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&funding));
    fixture.mine(6);
    let coin = out(&funding, 0);
    let raw = raw(2, &[coin], &[(5 * COIN, foreign(9))]);
    let options = format!(
        "\"fee_rate\": 2, \"add_inputs\": false, \"solving_data\": {{\"pubkeys\": [{:?}], \"scripts\": [{:?}]}}",
        rbw_coreutil::hex_str(key.pub_key().as_bytes()),
        rbw_coreutil::hex_str(inner.as_bytes())
    );

    let honest = funded(&process, &raw, &options);
    assert_eq!(10 * COIN - paid(&honest.tx), honest.fee);
    for by in [-COIN, COIN] {
        fixture.chain.misreport(
            coin,
            TxOut {
                value: 10 * COIN + by,
                script_pub_key: script.clone(),
            },
        );
        let funded = funded(&process, &raw, &options);
        assert_eq!(funded.tx.inputs.len(), 1);
        assert_eq!(10 * COIN - paid(&funded.tx), funded.fee, "{by}");
        assert_eq!(funded.fee, honest.fee, "{by}");
    }

    fixture.chain.withhold(funding.txid());
    assert_eq!(
        not_funded(&process, &raw, &options),
        "-4: Unable to find UTXO for external input"
    );
}

/// `test_add_inputs_default_value` and `test_preset_inputs_selection`
/// (`core:test/functional/wallet_fundrawtransaction.py:1115-1283`).
#[test]
fn preset_inputs() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[5 * COIN, 5 * COIN, 5 * COIN]);
    let coins: Vec<OutPoint> = unspent(&process, 1).iter().map(|coin| coin.0).collect();
    let input = |index: usize| {
        let OutPoint { txid, index } = coins[index];
        format!("{{\"txid\": \"{txid}\", \"vout\": {index}}}")
    };
    let to = foreign_address(9);
    let send = |amount: u32, options: &str| {
        format!("[[{{{to:?}: {amount}}}], null, null, 1, {{\"add_to_wallet\": false, {options}}}]")
    };
    let psbt = |amount: u32, inputs: &str, options: &str| {
        format!("[[{inputs}], [{{{to:?}: {amount}}}], 0, {{\"fee_rate\": 1{options}}}]")
    };
    let inputs_of = |result: &Value| -> Vec<OutPoint> {
        let psbt = decode_base64_psbt(&st(result, "psbt")).unwrap();
        psbt.inputs
            .iter()
            .map(|input| OutPoint {
                txid: input.prev_txid,
                index: input.prev_out,
            })
            .collect()
    };
    let [one, two] = [input(0), input(1)];

    // Without inputs the wallet takes its own, with some it does not.
    let result = done(&process, "send", &send(3, "\"locktime\": 0"));
    assert_eq!(js(&result, "complete"), "true");
    let only = format!("\"inputs\": [{one}]");
    assert_eq!(refused(&process, "send", &send(8, &only)), PRESET);
    let added = format!("\"inputs\": [{one}], \"add_inputs\": true");
    let result = done(&process, "send", &send(8, &added));
    assert_eq!(inputs_of(&result).len(), 2);
    let enough = format!("\"inputs\": [{one}, {two}], \"add_inputs\": true");
    let mut found = inputs_of(&done(&process, "send", &send(8, &enough)));
    found.sort();
    let mut expected = coins[..2].to_vec();
    expected.sort();
    assert_eq!(found, expected);
    done(&process, "send", &send(8, "\"add_inputs\": true"));
    assert_eq!(
        refused(&process, "send", &send(3, "\"add_inputs\": false")),
        PRESET
    );

    let call = "walletcreatefundedpsbt";
    assert_eq!(inputs_of(&done(&process, call, &psbt(8, "", ""))).len(), 2);
    assert_eq!(refused(&process, call, &psbt(8, &one, "")), PRESET);
    let add = ", \"add_inputs\": true";
    assert_eq!(
        inputs_of(&done(&process, call, &psbt(8, &one, add))).len(),
        2
    );
    let both = format!("{one}, {two}");
    let mut found = inputs_of(&done(&process, call, &psbt(8, &both, add)));
    found.sort();
    assert_eq!(found, expected);
    done(&process, call, &psbt(8, "", add));
    let none = ", \"add_inputs\": false";
    assert_eq!(refused(&process, call, &psbt(3, "", none)), PRESET);

    // They count once.
    let most = format!("\"inputs\": [{one}, {two}], \"add_inputs\": true");
    assert_eq!(refused(&process, "send", &send(19, &most)), NOT_ENOUGH);
    let shared = format!("{most}, \"subtract_fee_from_outputs\": [0]");
    assert_eq!(refused(&process, "send", &send(19, &shared)), NOT_ENOUGH);

    // Other things of `walletcreatefundedpsbt`.
    let result = done(
        &process,
        call,
        &psbt(1, "", ", \"changePosition\": 1, \"lockUnspents\": true"),
    );
    assert_eq!(js(&result, "changepos"), "1");
    let made = decode_base64_psbt(&st(&result, "psbt")).unwrap();
    let tx = made.unsigned_tx().unwrap();
    assert_eq!(tx.lock_time, 0);
    assert_eq!(
        rbw_coreutil::parse_fixed_point(&js(&result, "fee"), 8),
        Some(5 * COIN - paid(&tx))
    );
    assert!(!made.inputs[0].hd_keypaths.is_empty());
    assert!(!made.inputs[0].is_signed());
    assert!(!made.outputs[1].hd_keypaths.is_empty());
    assert_eq!(len(&done(&process, "listlockunspent", "[]")), 1);
    let bare = done(
        &process,
        call,
        &format!("[[], [{{{to:?}: 1}}], 7, {{}}, false, 3, 0]"),
    );
    let bare = decode_base64_psbt(&st(&bare, "psbt")).unwrap();
    assert!(bare.inputs[0].hd_keypaths.is_empty());
    let tx = bare.unsigned_tx().unwrap();
    assert_eq!((tx.lock_time, tx.version), (7, 3));
    assert_eq!(
        refused(
            &process,
            call,
            &format!("[[], [{{{to:?}: 1}}], 0, {{}}, true, 2, 1]")
        ),
        "-8: The PSBT version can only be 2 or 0"
    );
}

/// `test_weight_calculation` (`core:test/functional/wallet_fundrawtransaction.py:1285-1313`).
#[test]
fn weight_calculation() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[5 * COIN, 5 * COIN]);
    let coin = coin_of(&process, 5 * COIN);
    let first = funded(
        &process,
        &raw(2, &[coin], &[(8 * COIN, foreign(9))]),
        "\"fee_rate\": 10, \"change_type\": \"bech32\"",
    );
    let size = (4 * (10 + 41 * 2 + 31 * 2) + 2 + 107 * 2 + 3) / 4;
    assert_eq!(first.fee, size * 10);

    let key = key(7);
    let script = Script::new().op(0).data(&key.pub_key().id().0);
    let funding = receive(&fixture, &script, 5 * COIN);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&funding));
    fixture.chain.deliver();
    let descriptor = format!("wpkh({})", rbw_coreutil::hex_str(key.pub_key().as_bytes()));
    let second = funded(
        &process,
        &raw(2, &[out(&funding, 0)], &[(13 * COIN, foreign(9))]),
        &format!(
            "\"fee_rate\": 10, \"change_type\": \"bech32\", \"solving_data\": {{\"descriptors\": [{:?}]}}",
            super::with_checksum(&descriptor)
        ),
    );
    let size = (4 * (10 + 41 * 3 + 31 * 2) + 2 + 107 * 2 + 108 + 3) / 4;
    assert_eq!(second.fee, size * 10);
}

/// `test_include_unsafe`, `test_feerate_rounding`, `test_input_confs_control` and `test_cannot_cover_fees`
/// (`core:test/functional/wallet_fundrawtransaction.py:1347-1379`, `:1441-1523`, `:1548-1585`).
#[test]
fn which_coins() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    let theirs: Vec<Transaction> = (0..2)
        .map(|_| {
            let (_, script) = new_address(&process, "");
            let tx = receive(&fixture, &script, 5 * COIN);
            fixture.chain.add_to_mempool(&tx);
            tx
        })
        .collect();
    fixture.chain.deliver();
    let raw_ = raw(2, &[], &[(75 * COIN / 10, foreign(9))]);
    assert_eq!(not_funded(&process, &raw_, ""), NOT_ENOUGH);
    let unsafe_ = funded(&process, &raw_, "\"include_unsafe\": true, \"fee_rate\": 1");
    assert!(theirs.iter().all(|tx| spends(&unsafe_.tx, &out(tx, 0))));
    confirm(&fixture);
    funded(
        &process,
        &raw_,
        "\"include_unsafe\": false, \"fee_rate\": 1",
    );

    let fixture = Fixture::new();
    let process = rich(&fixture, &[COIN]);
    assert_eq!(
        not_funded(
            &process,
            &raw(2, &[], &[(COIN - 202, foreign(9))]),
            "\"fee_rate\": 1.85"
        ),
        "-4: The total exceeds your balance when the 0.00000078 transaction fee is included."
    );

    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    fund(&fixture, &process, &[COIN, COIN]);
    fund(&fixture, &process, &[COIN, COIN]);
    let (own, _) = new_address(&process, "");
    let mine = string(
        &process,
        "sendtoaddress",
        &format!("[{own:?}, 0.5, null, null, null, null, null, null, null, 1]"),
    );
    fixture.chain.deliver();
    let first = funded(
        &process,
        &raw(2, &[], &[(COIN / 10, foreign(9))]),
        "\"fee_rate\": 1, \"maxconf\": 0",
    );
    assert_eq!(first.tx.inputs.len(), 1);
    assert_eq!(first.tx.inputs[0].prevout.txid.to_string(), mine);
    let more = raw(2, &[first.tx.inputs[0].prevout], &[(COIN, foreign(9))]);
    assert_eq!(
        not_funded(
            &process,
            &more,
            "\"add_inputs\": true, \"minconf\": 9, \"fee_rate\": 10"
        ),
        NOT_ENOUGH
    );
    let deep = funded(
        &process,
        &more,
        "\"add_inputs\": true, \"minconf\": 2, \"fee_rate\": 10",
    );
    assert!(deep.tx.inputs.len() >= 2);
    let confirmed = unspent(&process, 2);
    for input in &deep.tx.inputs {
        let outpoint = input.prevout;
        assert!(
            outpoint == first.tx.inputs[0].prevout
                || confirmed.iter().any(|coin| coin.0 == outpoint)
        );
    }
    assert_eq!(
        not_funded(&process, &more, "\"minconf\": 3, \"maxconf\": 2"),
        "-8: maxconf can't be lower than minconf: 2 < 3"
    );

    let fixture = Fixture::new();
    let process = rich(&fixture, &[30_000_000, 15_000_000]);
    let exceeds =
        "-4: The total exceeds your balance when the 0.00000042 transaction fee is included.";
    let all = raw(2, &[], &[(45_000_000, foreign(9))]);
    assert_eq!(not_funded(&process, &all, "\"fee_rate\": 1"), exceeds);
    funded(&process, &all, "\"subtractFeeFromOutputs\": [0]");
    assert_eq!(not_funded(&process, &all, "\"minconf\": 6"), NOT_ENOUGH);
    let coin = coin_of(&process, 15_000_000);
    let all = raw(2, &[coin], &[(45_000_000, foreign(9))]);
    assert_eq!(not_funded(&process, &all, "\"fee_rate\": 1"), exceeds);
    funded(&process, &all, "\"subtractFeeFromOutputs\": [0]");
    let one = raw(2, &[coin], &[(15_000_000, foreign(9))]);
    assert_eq!(
        not_funded(&process, &one, "\"fee_rate\": 1, \"add_inputs\": false"),
        PRESET
    );
    funded(
        &process,
        &one,
        "\"subtractFeeFromOutputs\": [0], \"add_inputs\": false",
    );
}

/// `test_22670` (`core:test/functional/wallet_fundrawtransaction.py:1381-1439`).
#[test]
fn approximate_best_subset() {
    let fixture = Fixture::new();
    // The mocked node charges 10,000 sat/vB for relay: the default -rbwmaxfeerate (1,000 sat/vB) would clamp it,
    // and half the assertions here exist to see the fee at the full relay rate. Raise the operator ceiling instead.
    let process = wallet_with(
        &fixture,
        &[FALLBACK, ("-discardfee", "0"), ("-rbwmaxfeerate", "10")],
    );
    fixture
        .chain
        .relay_min_fee
        .store(10_000_000, std::sync::atomic::Ordering::Relaxed);
    fund(&fixture, &process, &[COIN, COIN, COIN]);
    let with_change = funded(&process, &raw(2, &[], &[(15 * COIN / 10, foreign(9))]), "");
    let raw_ = raw(2, &[], &[(2 * COIN, foreign(9))]);
    let without = funded(&process, &raw_, "\"subtractFeeFromOutputs\": [0]");
    let overhead = i64::try_from(raw_.len() / 2).unwrap() * 10_000;
    let cost_of_change = with_change.fee - without.fee;
    assert!(without.fee > COIN / 100);
    let lower = 2 * COIN + 1 - without.fee;
    let upper = 2 * COIN - cost_of_change - overhead - COIN / 100;
    assert!(upper >= lower);
    for target in [lower, upper] {
        let result = funded(&process, &raw(2, &[], &[(target, foreign(9))]), "");
        assert_eq!(result.tx.inputs.len(), 3);
    }
}

/// `test_watchonly`, `test_all_watched_funds` and `test_watchonly_cannot_grind_r`
/// (`core:test/functional/wallet_fundrawtransaction.py:745-802`, `:1525-1546`).
#[test]
fn watch_only() {
    let signer = Fixture::new();
    let with_keys = wallet_with(&signer, &[FALLBACK]);
    let keys = done(&with_keys, "listdescriptors", "[]");
    let fixture = Fixture::new();
    let process = fixture.process_with({
        let mut config = fixture.config();
        config.options.push(rbw_ipc::WalletOption {
            name: FALLBACK.0.to_owned(),
            value: FALLBACK.1.as_bytes().to_vec(),
        });
        config
    });
    done(&process, "createwallet", r#"["w", true]"#);
    let result = done(
        &process,
        "importdescriptors",
        &format!("[{}]", js(&keys, "descriptors")),
    );
    assert!(
        result
            .get_values()
            .unwrap()
            .iter()
            .all(|one| js(one, "success") == "true")
    );
    let address = string(&with_keys, "getnewaddress", r#"["", "legacy"]"#);
    let script = super::script_of(&with_keys, &address);
    for side in [&fixture, &signer] {
        let funding = receive(side, &script, 10 * COIN);
        side.chain.mine(&foreign(1), std::slice::from_ref(&funding));
        side.chain.deliver();
    }
    let raw_ = raw(2, &[], &[(5 * COIN, foreign(9))]);
    let watched = funded(&process, &raw_, "\"fee_rate\": 10");
    let own = funded(&with_keys, &raw_, "\"fee_rate\": 10");
    assert!(watched.change >= 0);
    assert_eq!(watched.tx.inputs.len(), 1);
    // A signature that is one byte longer.
    assert_eq!(watched.fee, own.fee + 10);

    let all = raw(2, &[], &[(10 * COIN, foreign(9))]);
    let all = funded(&process, &all, "\"subtractFeeFromOutputs\": [0]");
    assert_eq!(all.change, -1);
    assert_eq!(all.fee + paid(&all.tx), 10 * COIN);

    // `send` and `sendall` give a PSBT (`core:test/functional/wallet_sendall.py:291-313`).
    let to = foreign_address(9);
    for (method, params) in [
        ("send", format!("[{{{to:?}: 1}}]")),
        ("sendall", format!("[[{to:?}]]")),
    ] {
        let result = done(&process, method, &params);
        assert_eq!(js(&result, "complete"), "false", "{method}");
        assert!(at(&result, "txid").is_null() && at(&result, "hex").is_null());
        let psbt = decode_base64_psbt(&st(&result, "psbt")).unwrap();
        assert_eq!(psbt.inputs.len(), 1);
        assert!(!psbt.inputs[0].hd_keypaths.is_empty());
    }
    assert!(fixture.chain.mempool().is_empty());
    assert_eq!(
        refused(&process, "sendtoaddress", &format!("[{to:?}, 1]")),
        "-4: Error: Private keys are disabled for this wallet"
    );
}

/// A wallet of `core:test/functional/wallet_spend_unconfirmed.py`. The fields are dropped in their order: the wallet is
/// closed before its folder is removed.
struct Unconfirmed {
    process: Process,
    fixture: Fixture,
}

/// `target_fee_rate`.
const TARGET: i64 = 30;

impl Unconfirmed {
    fn new(coins: usize) -> Self {
        let fixture = Fixture::new();
        let process = rich(&fixture, &vec![2 * COIN; coins]);
        Self { process, fixture }
    }

    /// `sendtoaddress` of hundredths of a coin, to the wallet or to somebody.
    fn send(&self, own: bool, hundredths: i64, rate: i64) -> Transaction {
        self.send_with(own, hundredths, rate, false)
    }

    fn send_with(&self, own: bool, hundredths: i64, rate: i64, subtract: bool) -> Transaction {
        let to = if own {
            new_address(&self.process, "").0
        } else {
            foreign_address(9)
        };
        let txid = string(
            &self.process,
            "sendtoaddress",
            &format!(
                "[{to:?}, {}.{:02}, null, null, {subtract}, null, null, null, null, {rate}]",
                hundredths / 100,
                hundredths % 100
            ),
        );
        self.fixture.chain.deliver();
        sent(&self.fixture, &txid)
    }

    fn fee(&self, tx: &Transaction) -> i64 {
        fee_of(&self.process, &tx.txid().to_string())
    }

    /// Whether these pay together what is asked for, and at most a hundredth more.
    fn check(&self, txs: &[&Transaction], rate: i64) {
        let fee: i64 = txs.iter().map(|tx| self.fee(tx)).sum();
        let size: i64 = txs.iter().map(|tx| virtual_size_of(tx)).sum();
        assert!(fee >= rate * size, "{fee} for {size}");
        assert!(100 * fee <= 101 * rate * size, "{fee} for {size}");
    }

    fn only_spends(&self, tx: &Transaction, parents: &[&Transaction]) {
        let mut found: Vec<Txid> = tx.inputs.iter().map(|input| input.prevout.txid).collect();
        let mut expected: Vec<Txid> = parents.iter().map(|tx| tx.txid()).collect();
        found.sort();
        expected.sort();
        assert_eq!(found, expected);
    }
}

/// `core:test/functional/wallet_spend_unconfirmed.py:60-278`.
#[test]
fn unconfirmed_parents() {
    // A parent that pays more.
    let wallet = Unconfirmed::new(1);
    let parent = wallet.send(true, 100, 3 * TARGET);
    let child = wallet.send(false, 50, TARGET);
    wallet.only_spends(&child, &[&parent]);
    wallet.check(&[&child], TARGET);

    // One that pays less, and with its parent.
    let wallet = Unconfirmed::new(1);
    let parent = wallet.send(true, 100, 1);
    let child = wallet.send(false, 50, TARGET);
    wallet.only_spends(&child, &[&parent]);
    wallet.check(&[&parent, &child], TARGET);

    let wallet = Unconfirmed::new(1);
    let grandparent = wallet.send(true, 180, 1);
    let parent = wallet.send(true, 150, 2);
    let child = wallet.send(false, 130, TARGET);
    wallet.only_spends(&child, &[&parent]);
    wallet.check(&[&grandparent, &parent, &child], TARGET);

    // Two parents, of which one pays more.
    for (first, second) in [(2, 1), (2 * TARGET, 1)] {
        let wallet = Unconfirmed::new(2);
        let one = wallet.send(true, 150, first);
        let two = wallet.send(true, 150, second);
        let child = wallet.send(false, 280, TARGET);
        wallet.only_spends(&child, &[&one, &two]);
        if first < TARGET {
            wallet.check(&[&one, &two, &child], TARGET);
        } else {
            wallet.check(&[&two, &child], TARGET);
        }
    }

    // A grandparent that pays more, and one that pays less, than the parent.
    let wallet = Unconfirmed::new(1);
    wallet.send(true, 180, 10 * TARGET);
    let parent = wallet.send(true, 150, 1);
    let child = wallet.send(false, 130, TARGET);
    wallet.only_spends(&child, &[&parent]);
    wallet.check(&[&parent, &child], TARGET);

    let wallet = Unconfirmed::new(1);
    let grandparent = wallet.send(true, 180, 5);
    let parent = wallet.send(true, 150, 1);
    let child = wallet.send(false, 130, TARGET);
    wallet.only_spends(&child, &[&parent]);
    wallet.check(&[&grandparent, &parent, &child], TARGET);

    // The recipient pays.
    let wallet = Unconfirmed::new(1);
    let parent = wallet.send(true, 100, 1);
    let child = wallet.send_with(false, 50, TARGET, true);
    wallet.only_spends(&child, &[&parent]);
    wallet.check(&[&parent, &child], TARGET);
    assert!(value_to(&child, &foreign(9)).unwrap() < COIN / 2);
}

/// `core:test/functional/wallet_spend_unconfirmed.py:280-435`.
#[test]
fn unconfirmed_relatives() {
    // Selected by the caller.
    let wallet = Unconfirmed::new(1);
    let parent = wallet.send(true, 100, 1);
    let to = foreign_address(9);
    let result = done(
        &wallet.process,
        "send",
        &format!(
            "[[{{{to:?}: 0.5}}], null, null, {TARGET}, {{\"add_inputs\": true, \"inputs\": [{{\"txid\": \"{}\", \"vout\": 0}}]}}]",
            parent.txid()
        ),
    );
    wallet.fixture.chain.deliver();
    let child = sent(&wallet.fixture, &st(&result, "txid"));
    wallet.only_spends(&child, &[&parent]);
    wallet.check(&[&parent, &child], TARGET);

    // Replaced.
    let wallet = Unconfirmed::new(1);
    let parent = wallet.send(true, 100, 1);
    let child = wallet.send(false, 50, TARGET);
    wallet.check(&[&parent, &child], TARGET);
    let result = done(
        &wallet.process,
        "bumpfee",
        &format!("[\"{}\", {{\"fee_rate\": {}}}]", child.txid(), 2 * TARGET),
    );
    wallet.fixture.chain.deliver();
    let bumped = sent(&wallet.fixture, &st(&result, "txid"));
    wallet.only_spends(&bumped, &[&parent]);
    wallet.check(&[&parent, &bumped], 2 * TARGET);

    // Both outputs of one parent, which is paid for once.
    let wallet = Unconfirmed::new(1);
    let parent = wallet.send(true, 100, 1);
    let child = wallet.send(false, 150, TARGET);
    wallet.only_spends(&child, &[&parent, &parent]);
    wallet.check(&[&parent, &child], TARGET);

    // A sibling that pays little, and one that pays for the parent.
    let wallet = Unconfirmed::new(1);
    let parent = wallet.send(true, 100, 2);
    wallet.send(false, 90, 1);
    let child = wallet.send(false, 50, TARGET);
    wallet.only_spends(&child, &[&parent]);
    wallet.check(&[&parent, &child], TARGET);

    let wallet = Unconfirmed::new(1);
    let parent = wallet.send(true, 100, 1);
    wallet.send(false, 90, 3 * TARGET);
    let child = wallet.send(false, 50, TARGET);
    wallet.only_spends(&child, &[&parent]);
    wallet.check(&[&child], TARGET);

    // A confirmed and an unconfirmed parent.
    let wallet = Unconfirmed::new(1);
    let confirmed = wallet.send(true, 100, TARGET);
    confirm(&wallet.fixture);
    let unconfirmed = wallet.send(true, 50, TARGET / 2);
    let child = wallet.send(false, 140, TARGET);
    wallet.only_spends(&child, &[&confirmed, &unconfirmed]);
    let rate = wallet.fee(&child) / virtual_size_of(&child);
    assert!(rate >= TARGET);

    // A cluster that is too large to say. The bump fees of each coin are asked first, for every coin, and come back as
    // none: `AvailableCoins` takes one with `at()` (core:src/wallet/spend.cpp:516, core:src/node/mini_miner.cpp:311), and
    // the call ends with what the exception says. The text of `:796` would need the larger question to work and the
    // smaller one to fail.
    let wallet = Unconfirmed::new(1);
    wallet.send(true, 100, 1);
    wallet
        .fixture
        .chain
        .policy(|policy| policy.no_bump_fees = true);
    let error = refused(
        &wallet.process,
        "sendtoaddress",
        &format!("[{to:?}, 0.5, null, null, null, null, null, null, null, {TARGET}]"),
    );
    assert_eq!(error, "-1: map::at");
}

/// What somebody pays the wallet in a transaction of a version, not confirmed, with another output to [`foreign`] 3.
fn receive_version(fixture: &Fixture, script: &Script, value: i64, version: u32) -> Transaction {
    let mut tx = receive(fixture, script, value);
    tx.version = version;
    tx.outputs[1].script_pub_key = foreign(3);
    fixture.chain.add_to_mempool(&tx);
    fixture.chain.deliver();
    tx
}

/// A raw transaction of a version and size, with one output of 5 coins: `bulk_tx` (`core:test/functional/wallet_v3_txs.py:82-84`).
fn bulk(version: u32, size: usize) -> String {
    let make = |more: usize| {
        let mut script = vec![0x6a];
        script.resize(1 + more, 0x51);
        let mut tx = tx(&[], &[(5 * COIN, Script::from(script))]);
        tx.version = version;
        tx
    };
    let empty = usize::try_from(virtual_size_of(&make(0))).unwrap();
    let tx = make(size - empty - 2);
    assert_eq!(usize::try_from(virtual_size_of(&tx)).unwrap(), size);
    encode_hex_tx(&tx)
}

const UNSAFE: &str = "\"include_unsafe\": true";

/// `core:test/functional/wallet_v3_txs.py:135-178` and `:233-268`.
#[test]
fn versions_do_not_mix() {
    for (theirs, own) in [(2, 3), (3, 2)] {
        let fixture = Fixture::new();
        let process = wallet_with(&fixture, &[FALLBACK]);
        let (_, script) = new_address(&process, "");
        let parent = receive_version(&fixture, &script, 2 * COIN, theirs);
        assert_eq!(unspent(&process, 0)[0].0, out(&parent, 0));
        let plain = raw(own, &[], &[(COIN, foreign(9))]);
        assert_eq!(not_funded(&process, &plain, UNSAFE), NOT_ENOUGH);
        let preset = raw(own, &[out(&parent, 0)], &[(2 * COIN - 120, foreign(9))]);
        assert_eq!(
            not_funded(&process, &preset, ""),
            format!(
                "-4: Can't spend unconfirmed version {theirs} pre-selected input with a version {own} tx"
            )
        );
        confirm(&fixture);
        let result = funded(&process, &plain, "");
        assert_eq!(result.tx.version, own);
    }
    // One and two do (`core:test/functional/wallet_v3_txs.py:561-575`).
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    let (_, script) = new_address(&process, "");
    receive_version(&fixture, &script, 2 * COIN, 1);
    funded(&process, &raw(2, &[], &[(COIN, foreign(9))]), UNSAFE);
}

/// `core:test/functional/wallet_v3_txs.py:180-202`, `:298-329` and `:578-641`: one child, and no grandchild.
#[test]
fn topology_of_truc() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    let (_, script) = new_address(&process, "");
    let parent = receive_version(&fixture, &script, 2 * COIN, 3);
    let mut sibling = tx(&[out(&parent, 1)], &[(COIN, foreign(4))]);
    sibling.version = 3;
    fixture.chain.add_to_mempool(&sibling);
    fixture.chain.deliver();
    let raw_ = raw(3, &[], &[(199 * COIN / 100, foreign(9))]);
    assert_eq!(not_funded(&process, &raw_, UNSAFE), NOT_ENOUGH);
    // When it is gone, there is a place for another.
    fixture
        .chain
        .remove_from_mempool(&sibling.txid(), crate::chain::RemovalReason::SizeLimit);
    fixture.chain.deliver();
    let child = funded(&process, &raw_, UNSAFE);
    assert!(spends(&child.tx, &out(&parent, 0)));

    // Outputs of one parent only.
    let (_, script) = new_address(&process, "");
    receive_version(&fixture, &script, 2 * COIN, 3);
    assert_eq!(unspent(&process, 0).len(), 2);
    let three = raw(3, &[], &[(3 * COIN, foreign(9))]);
    assert_eq!(not_funded(&process, &three, UNSAFE), NOT_ENOUGH);

    // The third generation.
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN]);
    for _ in 0..2 {
        let (to, _) = new_address(&process, "");
        done(
            &process,
            "sendall",
            &format!("[[{to:?}], null, null, null, {{\"version\": 3}}]"),
        );
        fixture.chain.deliver();
        assert_eq!(unspent(&process, 0).len(), 1);
    }
    let to = foreign_address(9);
    assert_eq!(
        refused(
            &process,
            "send",
            // `version` is an argument of `send` of its own, and an option of `sendall` (core:src/wallet/rpc/spend.cpp:1241, :1349).
            &format!("[{{{to:?}: 10}}, null, null, null, null, 3]")
        ),
        NOT_ENOUGH
    );
    let raw_ = raw(3, &[], &[(10 * COIN, foreign(9))]);
    assert_eq!(not_funded(&process, &raw_, UNSAFE), NOT_ENOUGH);
    assert_eq!(
        refused(
            &process,
            "sendall",
            &format!("[[{to:?}], null, null, null, {{\"version\": 3}}]")
        ),
        "-6: Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option."
    );
}

/// `core:test/functional/wallet_v3_txs.py:362-442` and `:531-558`.
#[test]
fn weights_of_truc() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN]);
    assert_eq!(not_funded(&process, &bulk(3, 9_900), UNSAFE), TOO_HEAVY);
    funded(&process, &bulk(2, 9_900), "");
    let own = "-4: Maximum transaction weight is less than transaction weight without inputs";
    assert_eq!(
        not_funded(
            &process,
            &bulk(3, 5_000),
            "\"include_unsafe\": true, \"max_tx_weight\": 5000"
        ),
        own
    );
    // MIN_STANDARD_TX_NONWITNESS_SIZE is 65 (core:src/policy/policy.h:40, core:src/wallet/spend.cpp:1079).
    for weight in ["259", "400001"] {
        assert_eq!(
            not_funded(
                &process,
                &bulk(2, 500),
                &format!("\"max_tx_weight\": {weight}")
            ),
            "-4: Maximum transaction weight must be between 260 and 400000"
        );
    }
    let recipients = |count: u8| -> String {
        let all: Vec<String> = (0..count)
            .flat_map(|n| {
                [0x20, 0x21].map(|m| {
                    let mut hash = [m; 20];
                    hash[0] = n;
                    let script = Script::new().op(0).data(&hash);
                    let (_, destination) = rbw_keys::extract_destination(&script);
                    let params = &rbw_keys::params::REGTEST;
                    format!(
                        "{:?}",
                        rbw_keys::key_io::encode_destination(&destination, params)
                    )
                })
            })
            .collect();
        all.join(",")
    };
    let sweep = |count: u8, version: u32| {
        format!(
            "[[{}], null, null, null, {{\"add_to_wallet\": false, \"version\": {version}}}]",
            recipients(count)
        )
    };
    done(&process, "sendall", &sweep(161, 2));
    assert_eq!(
        refused(&process, "sendall", &sweep(161, 3)),
        "-4: Transaction too large."
    );

    // A child.
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK]);
    let (_, script) = new_address(&process, "");
    receive_version(&fixture, &script, 10 * COIN, 3);
    assert_eq!(not_funded(&process, &bulk(3, 900), UNSAFE), TOO_HEAVY);
    assert_eq!(
        not_funded(
            &process,
            &bulk(3, 500),
            "\"include_unsafe\": true, \"max_tx_weight\": 500"
        ),
        own
    );
    confirm(&fixture);
    funded(&process, &bulk(3, 900), "");
}

/// `core:test/functional/wallet_v3_txs.py:468-520`.
#[test]
fn sendall_of_versions() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[2 * COIN, 2 * COIN]);
    let confirmed: Vec<OutPoint> = unspent(&process, 1).iter().map(|coin| coin.0).collect();
    let to = foreign_address(9);
    let pay = |version: u32| {
        let (_, script) = new_address(&process, "");
        let mut parent = receive(&fixture, &script, 2 * COIN);
        parent.version = version;
        fixture.chain.add_to_mempool(&parent);
        fixture.chain.deliver();
        out(&parent, 0)
    };
    let (two, three) = (pay(2), pay(3));
    let sweep = |version: u32, inputs: &[OutPoint]| {
        let inputs: Vec<String> = inputs
            .iter()
            .map(|input| {
                format!(
                    "{{\"txid\": \"{}\", \"vout\": {}}}",
                    input.txid, input.index
                )
            })
            .collect();
        format!(
            "[[{to:?}], null, null, null, {{\"add_to_wallet\": false, \"version\": {version}, \"inputs\": [{}]}}]",
            inputs.join(",")
        )
    };
    let all =
        |coin: OutPoint| -> Vec<OutPoint> { confirmed.iter().copied().chain([coin]).collect() };
    for (version, coin) in [(2, two), (3, three)] {
        let result = done(&process, "sendall", &sweep(version, &all(coin)));
        let tx = decode_hex_tx(&st(&result, "hex"), true, true).unwrap();
        assert_eq!(tx.version, version);
        assert_eq!(tx.inputs.len(), 3);
    }
    for (version, coin) in [(2, three), (3, two)] {
        let error = refused(&process, "sendall", &sweep(version, &all(coin)));
        assert_eq!(
            error,
            format!(
                "-8: Can't spend unconfirmed version {} pre-selected input with a version {version} tx",
                5 - version
            )
        );
    }
}
