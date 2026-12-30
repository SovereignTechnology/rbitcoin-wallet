//! What `core:test/functional/wallet_bumpfee.py` asserts of `bumpfee` and `psbtbumpfee`, on a chain that is played.

use std::sync::atomic::Ordering;

use rbw_coinselect::FeeRate;
use rbw_json::Value;
use rbw_keys::{OutPoint, Script, Transaction, TxOut, Txid};
use rbw_psbt::{PsbtVersion, decode_base64_psbt};

use super::spend_rpc::{FALLBACK, fee_at, fee_of, foreign_address, fund, sent, wallet_with};
use super::{COIN, Fixture, at, call, done, js, len, new_address, refused, script_of, st, string};
use crate::chain::Chain;
use crate::played::{foreign, out, tx};
use crate::policy::{int, virtual_size_of};
use crate::process::Process;

/// What the test's nodes are started with (`core:test/functional/wallet_bumpfee.py:60-63`).
const OPTIONS: &[(&str, &str)] = &[FALLBACK, ("-mintxfee", "0.00002")];

/// Coins of 100000 satoshis.
fn coins(fixture: &Fixture, count: usize) -> Process {
    let process = wallet_with(fixture, OPTIONS);
    fund(fixture, &process, &vec![100_000; count]);
    process
}

/// Signs a transaction of the wallet's, and it is in the mempool.
fn broadcast(fixture: &Fixture, process: &Process, mut tx: Transaction) -> String {
    let wallet = process.wallet().unwrap();
    assert!(wallet.lock_and(|st, state| state.sign_own_transaction(st, &mut tx)));
    fixture.chain.add_to_mempool(&tx);
    fixture.chain.deliver();
    tx.txid().to_string()
}

fn change_script(process: &Process) -> Script {
    script_of(process, &string(process, "getrawchangeaddress", "[]"))
}

/// `spend_one_input`, with a fee of 1000 satoshis.
fn spend_one_input(fixture: &Fixture, process: &Process, to: &Script) -> String {
    spend(fixture, process, &[(50_000, to.clone())], 49_000)
}

fn spend(fixture: &Fixture, process: &Process, to: &[(i64, Script)], change: i64) -> String {
    let unspent = done(process, "listunspent", "[]");
    let coin = unspent
        .values()
        .iter()
        .find(|coin| js(coin, "amount") == "0.00100000")
        .unwrap();
    let mut outputs = to.to_vec();
    if change > 0 {
        outputs.push((change, change_script(process)));
    }
    let mut tx = tx(&[outpoint(coin)], &outputs);
    tx.inputs[0].sequence = 0xffff_fffd;
    broadcast(fixture, process, tx)
}

fn outpoint(coin: &Value) -> OutPoint {
    OutPoint {
        txid: Txid::from_hex(&st(coin, "txid")).unwrap(),
        index: js(coin, "vout").parse().unwrap(),
    }
}

fn bump(process: &Process, txid: &str, options: &str) -> Value {
    done(process, "bumpfee", &format!("[{txid:?}, {{{options}}}]"))
}

fn refused_bump(process: &Process, txid: &str, options: &str) -> String {
    refused(process, "bumpfee", &format!("[{txid:?}, {{{options}}}]"))
}

fn satoshis(value: &Value, path: &str) -> i64 {
    rbw_coreutil::parse_fixed_point(&js(value, path), 8).unwrap()
}

fn spends(tx: &Transaction) -> Vec<OutPoint> {
    tx.inputs.iter().map(|input| input.prevout).collect()
}

fn is_sent(fixture: &Fixture, txid: &str) -> bool {
    fixture
        .chain
        .mempool()
        .iter()
        .any(|tx| tx.txid().to_string() == txid)
}

/// `test_simple_bumpfee_succeeds` (`core:test/functional/wallet_bumpfee.py:307-347`).
#[test]
fn simple() {
    let fixture = Fixture::new();
    let process = coins(&fixture, 4);
    let other = foreign_address(8);
    for (mode, options) in [
        ("default", String::new()),
        ("fee_rate", "\"fee_rate\": 100".to_owned()),
        ("new_outputs", format!("\"outputs\": {{{other:?}: 0.0003}}")),
    ] {
        let old = spend_one_input(&fixture, &process, &foreign(9));
        let old_tx = sent(&fixture, &old);
        let psbt = done(
            &process,
            "psbtbumpfee",
            &format!("[{old:?}, {{{options}}}]"),
        );
        assert!(at(&psbt, "txid").is_null());
        let decoded = decode_base64_psbt(&st(&psbt, "psbt")).unwrap();
        assert_eq!(decoded.inputs.len(), 1);
        assert!(!decoded.inputs[0].hd_keypaths.is_empty());
        let bumped = bump(&process, &old, &options);
        assert!(at(&bumped, "psbt").is_null());
        for result in [&psbt, &bumped] {
            assert_eq!(js(result, "errors"), "[]", "{mode}");
            assert_eq!(satoshis(result, "origfee"), 1000, "{mode}");
        }
        let fee = satoshis(&bumped, "fee");
        let txid = st(&bumped, "txid");
        let new = sent(&fixture, &txid);
        assert_eq!(spends(&new), spends(&old_tx), "{mode}");
        // The fallback fee is more than the old rate with the increment.
        let rate = if mode == "fee_rate" { 100_000 } else { 20_000 };
        assert_eq!(fee, fee_at(&new, rate), "{mode}");
        assert_eq!(fee_of(&process, &txid), fee);

        assert!(!is_sent(&fixture, &old));
        fixture.chain.deliver();
        let of = |txid: &str| done(&process, "gettransaction", &format!("[{txid:?}]"));
        let (old_info, new_info) = (of(&old), of(&txid));
        assert_eq!(js(&old_info, "walletconflicts"), format!("[{txid:?}]"));
        assert_eq!(st(&old_info, "replaced_by_txid"), txid);
        assert_eq!(st(&new_info, "replaces_txid"), old);
        assert_eq!(len(at(&new_info, "details")), 1);
        let expected = if mode == "new_outputs" {
            assert_eq!(new.outputs.len(), 2);
            other.clone()
        } else {
            // The change goes where it went.
            let scripts = |tx: &Transaction| -> std::collections::BTreeSet<Script> {
                tx.outputs
                    .iter()
                    .map(|output| output.script_pub_key.clone())
                    .collect()
            };
            assert_eq!(scripts(&new), scripts(&old_tx));
            foreign_address(9)
        };
        assert_eq!(st(&new_info, "details.0.address"), expected);

        // Once more is refused, and the new one can be bumped.
        assert_eq!(
            refused_bump(&process, &old, "\"fee_rate\": 100"),
            format!(
                "-4: Cannot bump transaction {old} which was already bumped by transaction {txid}"
            )
        );
        bump(&process, &txid, "\"fee_rate\": 150");
    }

    // Without a fallback fee: the old rate, one satoshi more for what was rounded, and 5 satoshis per vbyte.
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[]);
    fund(&fixture, &process, &[100_000]);
    let old = spend_one_input(&fixture, &process, &foreign(9));
    let mut rate = FeeRate::from_fee(1000, int(virtual_size_of(&sent(&fixture, &old))));
    rate += FeeRate::from_sat_per_kvb(5001);
    let bumped = bump(&process, &old, "");
    assert_eq!(satoshis(&bumped, "fee"), rate.fee(141));
}

/// `test_invalid_parameters` (`core:test/functional/wallet_bumpfee.py:120-190`).
#[test]
fn invalid_parameters() {
    let fixture = Fixture::new();
    let process = coins(&fixture, 2);
    let to = foreign_address(9);
    let txid = spend_one_input(&fixture, &process, &foreign(9));
    for (options, text) in [
        (r#""totalFee": 100"#, "-3: Unexpected key totalFee"),
        (r#""feeRate": 100"#, "-3: Unexpected key feeRate"),
        (
            r#""fee_rate": 1"#,
            "-8: Insufficient total fee 0.00000141, must be at least 0.00001015 (oldFee 0.00001 + incrementalFee 0.00000015)",
        ),
        (
            r#""fee_rate": 100000"#,
            "-4: Specified or calculated fee 0.141 is too high (cannot be higher than -maxtxfee 0.10)",
        ),
        (
            r#""fee_rate": 0"#,
            "-8: Insufficient total fee 0.00, must be at least 0.00001015 (oldFee 0.00001 + incrementalFee 0.00000015)",
        ),
        (
            r#""fee_rate": "0.000""#,
            "-8: Insufficient total fee 0.00, must be at least 0.00001015 (oldFee 0.00001 + incrementalFee 0.00000015)",
        ),
        (r#""fee_rate": """#, "-3: Invalid amount"),
        (r#""fee_rate": 1e-09"#, "-3: Invalid amount"),
        (r#""fee_rate": 1111111111111111"#, "-3: Invalid amount"),
        (r#""fee_rate": 0.0001"#, "-3: Invalid amount"),
        (r#""fee_rate": 31.99999999"#, "-3: Invalid amount"),
        (r#""fee_rate": -1"#, "-3: Amount out of range"),
        (
            r#""fee_rate": {"foo": "bar"}"#,
            "-3: Amount is not a number or string",
        ),
        (
            r#""fee_rate": true"#,
            "-3: Amount is not a number or string",
        ),
        (
            r#""conf_target": 100, "fee_rate": 100"#,
            "-8: Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
        ),
        (
            r#""estimate_mode": "economical", "fee_rate": 100"#,
            "-8: Cannot specify both estimate_mode and fee_rate",
        ),
        (
            r#""confTarget": 123, "conf_target": 456"#,
            "-8: confTarget and conf_target options should not both be set. Use conf_target (confTarget is deprecated).",
        ),
        (
            r#""estimate_mode": 42"#,
            "-3: JSON value of type number for field estimate_mode is not of expected type string",
        ),
        (
            r#""estimate_mode": "sat/B""#,
            "-8: Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"",
        ),
        (
            r#""outputs": []"#,
            "-8: Invalid parameter, output argument cannot be an empty array",
        ),
        (
            r#""outputs": [{"data": "deadbeef"}, {"data": "deadbeef"}]"#,
            "-8: Invalid parameter, duplicate key: data",
        ),
        (
            r#""original_change_index": -1"#,
            "-1: JSON integer out of range",
        ),
        (
            r#""original_change_index": 2"#,
            "-8: Change position is out of range",
        ),
        (
            r#""original_change_index": 2, "outputs": [{"data": "00"}]"#,
            "-8: The options 'outputs' and 'original_change_index' are incompatible. You can only either specify a new set of outputs, or designate a change output to be recycled.",
        ),
        (
            r#""psbt_version": 1"#,
            "-8: The PSBT version can only be 2 or 0",
        ),
    ] {
        assert_eq!(refused_bump(&process, &txid, options), text, "{options}");
    }
    assert_eq!(
        refused_bump(
            &process,
            &txid,
            &format!("\"outputs\": [{{{to:?}: 0.1}}, {{{to:?}: 0.2}}]")
        ),
        format!("-8: Invalid parameter, duplicated address: {to}")
    );
    assert_eq!(
        refused(&process, "bumpfee", r#"["00"]"#),
        "-8: txid must be of length 64 (not 2, for '00')"
    );
    let unknown = "11".repeat(32);
    assert_eq!(
        refused_bump(&process, &unknown, ""),
        "-5: Invalid or non-wallet transaction id"
    );

    // Encrypted and locked (`core:test/functional/wallet_bumpfee.py:733-740`).
    done(&process, "encryptwallet", r#"["pass"]"#);
    assert_eq!(
        refused_bump(&process, &txid, ""),
        "-13: Error: Please enter the wallet passphrase with walletpassphrase first."
    );
}

/// `test_bump_back_to_yourself` (`core:test/functional/wallet_bumpfee.py:192-239`).
#[test]
fn back_to_yourself() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, OPTIONS);
    fund(&fixture, &process, &[5 * COIN; 3]);
    let (to, script) = new_address(&process, "");
    let sent_ = done(&process, "send", &format!("[{{{to:?}: 9}}, null, null, 2]"));
    let mut txid = st(&sent_, "txid");
    let tx = sent(&fixture, &txid);
    assert_eq!((tx.inputs.len(), tx.outputs.len()), (2, 2));
    let change = tx
        .outputs
        .iter()
        .find(|output| output.script_pub_key != script)
        .unwrap()
        .script_pub_key
        .clone();
    let (_, destination) = rbw_keys::extract_destination(&change);
    let change_address =
        rbw_keys::key_io::encode_destination(&destination, &rbw_keys::params::REGTEST);
    for (rate, amount, inputs, outputs, total) in
        [(20, 10, 2, 1, 10), (40, 6, 2, 2, 10), (80, 12, 3, 2, 15)]
    {
        let bumped = bump(
            &process,
            &txid,
            &format!("\"fee_rate\": {rate}, \"outputs\": [{{{change_address:?}: {amount}}}]"),
        );
        fixture.chain.deliver();
        txid = st(&bumped, "txid");
        let fee = satoshis(&bumped, "fee");
        let tx = sent(&fixture, &txid);
        assert_eq!((tx.inputs.len(), tx.outputs.len()), (inputs, outputs));
        assert!(tx.outputs.iter().any(|output| {
            output.value == amount * COIN - fee && output.script_pub_key == change
        }));
        let paid: i64 = tx.outputs.iter().map(|output| output.value).sum();
        assert_eq!(paid + fee, total * COIN);
    }
}

/// `test_provided_change_pos` and `test_single_output` (`core:test/functional/wallet_bumpfee.py:241-305`).
#[test]
fn original_change_index() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, OPTIONS);
    fund(&fixture, &process, &[2 * COIN]);
    let (change, change_script) = new_address(&process, "");
    let (to, _) = new_address(&process, "");
    let result = done(
        &process,
        "send",
        &format!("[[{{{to:?}: 1}}], null, null, null, {{\"change_address\": {change:?}}}]"),
    );
    assert_eq!(js(&result, "complete"), "true");
    let txid = st(&result, "txid");
    let find = |txid: &str| -> (usize, i64) {
        let tx = sent(&fixture, txid);
        assert_eq!(tx.outputs.len(), 2);
        let index = tx
            .outputs
            .iter()
            .position(|output| output.script_pub_key == change_script)
            .unwrap();
        (index, tx.outputs[index].value)
    };
    let (index, value) = find(&txid);
    let bumped = bump(
        &process,
        &txid,
        &format!("\"original_change_index\": {index}"),
    );
    assert!(find(&st(&bumped, "txid")).1 < value);

    let fixture = Fixture::new();
    let process = coins(&fixture, 2);
    let unspent = done(&process, "listunspent", "[]");
    let (to, _) = new_address(&process, "");
    let (coin, vout) = (st(&unspent, "0.txid"), js(&unspent, "0.vout"));
    let result = done(
        &process,
        "sendall",
        &format!(
            "[[{to:?}], null, null, 2, {{\"inputs\": [{{\"txid\": {coin:?}, \"vout\": {vout}}}]}}]"
        ),
    );
    let txid = st(&result, "txid");
    assert_eq!(
        refused_bump(
            &process,
            &txid,
            "\"fee_rate\": 1100, \"original_change_index\": 0"
        ),
        "-4: Unable to create transaction. The transaction amount is too small to pay the fee"
    );
    let bumped = bump(
        &process,
        &txid,
        "\"fee_rate\": 10, \"original_change_index\": 0",
    );
    fixture.chain.deliver();
    let txid = st(&bumped, "txid");
    let tx = sent(&fixture, &txid);
    assert_eq!((tx.inputs.len(), tx.outputs.len()), (1, 1));
    let fee = satoshis(&bumped, "fee");
    assert_eq!(tx.outputs[0].value + fee, 100_000);
    assert_eq!(fee, fee_at(&tx, 10_000));

    // It is not told that it is change: another coin pays.
    let bumped = bump(&process, &txid, "\"fee_rate\": 20");
    let tx = sent(&fixture, &st(&bumped, "txid"));
    assert_eq!((tx.inputs.len(), tx.outputs.len()), (2, 2));
    let fee = satoshis(&bumped, "fee");
    assert_eq!(
        fee,
        FeeRate::from_sat_per_kvb(20_000).fee(int(virtual_size_of(&tx)))
    );
}

/// `test_notmine_bumpfee` (`core:test/functional/wallet_bumpfee.py:381-419`).
#[test]
fn inputs_of_others() {
    let fixture = Fixture::new();
    let process = coins(&fixture, 2);
    let coinbase = fixture.chain.mine(&foreign(2), &[]);
    fixture.chain.deliver();
    let unspent = done(&process, "listunspent", "[]");
    let mut tx = tx(
        &[outpoint(at(&unspent, "0")), out(&coinbase, 0)],
        &[(50 * COIN, foreign(9))],
    );
    for input in &mut tx.inputs {
        input.sequence = 0xffff_fffd;
        input.witness = vec![vec![0; 71], vec![2; 33]];
    }
    fixture.chain.add_to_mempool(&tx);
    fixture.chain.deliver();
    let txid = tx.txid().to_string();
    assert_eq!(
        refused_bump(&process, &txid, ""),
        "-4: Transaction contains inputs that don't belong to this wallet"
    );
    let old_rate = 100_000 / virtual_size_of(&tx);
    for options in [String::new(), format!("\"fee_rate\": {}", old_rate + 10)] {
        let bumped = done(
            &process,
            "psbtbumpfee",
            &format!("[{txid:?}, {{{options}}}]"),
        );
        assert_eq!(satoshis(&bumped, "origfee"), 100_000);
        assert!(satoshis(&bumped, "fee") > 100_000);
        let psbt = decode_base64_psbt(&st(&bumped, "psbt")).unwrap();
        let inputs: Vec<OutPoint> = psbt
            .inputs
            .iter()
            .map(|input| OutPoint {
                txid: input.prev_txid,
                index: input.prev_out,
            })
            .collect();
        assert!(spends(&tx).iter().all(|one| inputs.contains(one)));
    }
}

/// `core:test/functional/wallet_bumpfee.py:422-467`.
#[test]
fn descendants() {
    let fixture = Fixture::new();
    let process = coins(&fixture, 4);
    let (_, script) = new_address(&process, "");
    let parent = spend_one_input(&fixture, &process, &script);
    let parent_tx = sent(&fixture, &parent);
    let child = tx(&[out(&parent_tx, 0)], &[(20_000, foreign(9))]);
    let child = broadcast(&fixture, &process, child);
    let in_wallet = "-8: Transaction has descendants in the wallet";
    assert_eq!(refused_bump(&process, &parent, ""), in_wallet);

    // It is not in the mempool any more, and then given up.
    let child_id = Txid::from_hex(&child).unwrap();
    fixture
        .chain
        .remove_from_mempool(&child_id, crate::chain::RemovalReason::SizeLimit);
    fixture.chain.deliver();
    assert_eq!(refused_bump(&process, &parent, ""), in_wallet);
    done(&process, "abandontransaction", &format!("[{child:?}]"));
    let bumped = bump(&process, &parent, "\"fee_rate\": 100");
    assert!(is_sent(&fixture, &st(&bumped, "txid")));

    let parent = spend_one_input(&fixture, &process, &foreign(9));
    let parent_tx = sent(&fixture, &parent);
    let child = tx(&[out(&parent_tx, 0)], &[(20_000, foreign(9))]);
    fixture.chain.add_to_mempool(&child);
    fixture.chain.deliver();
    assert_eq!(
        refused_bump(&process, &parent, ""),
        "-8: Transaction has descendants in the mempool"
    );

    // Mined, its coin is not there any more (`core:test/functional/wallet_bumpfee.py:667-673`).
    let txid = spend_one_input(&fixture, &process, &foreign(9));
    let mined = sent(&fixture, &txid);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&mined));
    fixture.chain.deliver();
    let OutPoint { txid: coin, index } = mined.inputs[0].prevout;
    assert_eq!(
        refused_bump(&process, &txid, "\"fee_rate\": 100"),
        format!("-1: {coin}:{index} is already spent")
    );
}

/// `test_small_output_with_feerate_succeeds` (`core:test/functional/wallet_bumpfee.py:470-509`): when the change is used up, there is another
/// input.
#[test]
fn until_there_is_no_change() {
    let fixture = Fixture::new();
    let process = coins(&fixture, 3);
    let mut txid = spend_one_input(&fixture, &process, &foreign(9));
    let coin = sent(&fixture, &txid).inputs[0].prevout;
    let mut bumps = 0;
    loop {
        assert_eq!(spends(&sent(&fixture, &txid)), [coin]);
        let bumped = bump(&process, &txid, "");
        fixture.chain.deliver();
        assert!(!is_sent(&fixture, &txid));
        txid = st(&bumped, "txid");
        bumps += 1;
        assert!(bumps < 200);
        if satoshis(&bumped, "fee") > 50_000 {
            break;
        }
    }
    let inputs = spends(&sent(&fixture, &txid));
    assert!(inputs.len() > 1 && inputs.contains(&coin));
}

/// `test_dust_to_fee` (`core:test/functional/wallet_bumpfee.py:512-533`).
#[test]
fn dust_to_fee() {
    let fixture = Fixture::new();
    let process = coins(&fixture, 1);
    let txid = spend(&fixture, &process, &[(64_730, foreign(9))], 30_000);
    let bumped = bump(&process, &txid, "\"fee_rate\": 250");
    assert_eq!(js(&bumped, "fee"), "0.00035270");
    let tx = sent(&fixture, &st(&bumped, "txid"));
    assert_eq!(tx.outputs.len(), 1);
    assert_eq!(tx.outputs[0].value, 64_730);
}

/// `test_maxtxfee_fails` (`core:test/functional/wallet_bumpfee.py:535-547`), and `test_no_more_inputs_fails` (`:773-780`).
#[test]
fn too_much_for_it() {
    let fixture = Fixture::new();
    let process = wallet_with(
        &fixture,
        &[
            FALLBACK,
            ("-mintxfee", "0.00002"),
            ("-maxtxfee", "0.000025"),
        ],
    );
    fund(&fixture, &process, &[100_000]);
    let txid = spend_one_input(&fixture, &process, &foreign(9));
    assert_eq!(
        refused_bump(&process, &txid, ""),
        "-4: Unable to create transaction. Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)"
    );

    let fixture = Fixture::new();
    let process = coins(&fixture, 1);
    let (to, _) = new_address(&process, "");
    let result = done(&process, "sendall", &format!("[[{to:?}]]"));
    assert_eq!(
        refused_bump(&process, &st(&result, "txid"), ""),
        "-4: Unable to create transaction. The total exceeds your balance when the 0.00001051 transaction fee is included."
    );
}

/// `test_watchonly_psbt` (`core:test/functional/wallet_bumpfee.py:550-636`), without the signer.
#[test]
fn watch_only() {
    let signer = Fixture::new();
    let keys = done(&signer.wallet(), "listdescriptors", "[]");
    let public = |internal: bool| -> String {
        let list = at(&keys, "descriptors").get_values().unwrap().to_vec();
        list.iter()
            .find(|one| {
                st(one, "desc").starts_with("wpkh(") && js(one, "internal") == internal.to_string()
            })
            .map(|one| st(one, "desc"))
            .unwrap()
    };
    let fixture = Fixture::new();
    fixture.chain.relay_min_fee.store(100, Ordering::Relaxed);
    let process = fixture.process();
    done(&process, "createwallet", r#"["w", true, true]"#);
    let import = |internal: bool| {
        format!(
            r#"{{"desc": {:?}, "timestamp": 0, "range": [0, 10], "internal": {internal}, "active": true}}"#,
            public(internal)
        )
    };
    let result = done(
        &process,
        "importdescriptors",
        &format!("[[{}, {}]]", import(false), import(true)),
    );
    assert_eq!(
        super::json(&result),
        r#"[{"success":true},{"success":true}]"#
    );
    fund(&fixture, &process, &[100_000, 100_000]);
    let unspent = done(&process, "listunspent", "[]");
    let (coin, vout) = (st(&unspent, "0.txid"), js(&unspent, "0.vout"));
    let to = foreign_address(9);
    let funded = done(
        &process,
        "walletcreatefundedpsbt",
        &format!(
            r#"[[{{"txid": {coin:?}, "vout": {vout}}}], {{{to:?}: 0.0005}}, 0, {{"fee_rate": 1, "add_inputs": false}}, true]"#
        ),
    );
    let psbt = decode_base64_psbt(&st(&funded, "psbt")).unwrap();
    assert_eq!(psbt.inputs.len(), 1);
    let tx = psbt.unsigned_tx().unwrap();
    fixture.chain.add_to_mempool(&tx);
    fixture.chain.deliver();
    let txid = tx.txid().to_string();
    assert_eq!(
        refused_bump(&process, &txid, ""),
        "-4: bumpfee is not available with wallets that have private keys disabled. Use psbtbumpfee instead."
    );
    for (version, options) in [
        (PsbtVersion::V2, ""),
        (PsbtVersion::V0, ", \"psbt_version\": 0"),
    ] {
        let bumped = done(
            &process,
            "psbtbumpfee",
            &format!("[{txid:?}, {{\"fee_rate\": 500{options}}}]"),
        );
        let psbt = decode_base64_psbt(&st(&bumped, "psbt")).unwrap();
        assert_eq!(psbt.version(), version);
        assert!(psbt.inputs.len() > 1);
        assert_eq!(satoshis(&bumped, "origfee"), fee_of(&process, &txid));
        assert!(at(&bumped, "txid").is_null());
    }
}

/// `test_rebumping_not_replaceable` (`core:test/functional/wallet_bumpfee.py:649-664`), and what a replacement takes over (`:721-730`).
#[test]
fn sequences_and_metadata() {
    let fixture = Fixture::new();
    let process = coins(&fixture, 2);
    let txid = spend_one_input(&fixture, &process, &foreign(9));
    let bumped = bump(&process, &txid, "\"fee_rate\": 50, \"replaceable\": false");
    fixture.chain.deliver();
    let txid = st(&bumped, "txid");
    assert_eq!(sent(&fixture, &txid).inputs[0].sequence, 0xffff_fffe);
    let bumped = bump(&process, &txid, "\"fee_rate\": 100");
    assert_eq!(
        sent(&fixture, &st(&bumped, "txid")).inputs[0].sequence,
        0xffff_fffd
    );

    let to = foreign_address(9);
    let txid = string(
        &process,
        "sendtoaddress",
        &format!(r#"[{to:?}, 0.0005, "comment value", "to value"]"#),
    );
    let bumped = bump(&process, &txid, "\"fee_rate\": 100");
    let info = done(
        &process,
        "gettransaction",
        &format!("[{:?}]", st(&bumped, "txid")),
    );
    assert_eq!(st(&info, "comment"), "comment value");
    assert_eq!(st(&info, "to"), "to value");
}

/// `test_unconfirmed_not_spendable` (`core:test/functional/wallet_bumpfee.py:676-718`).
#[test]
fn replaced_outputs_are_not_spendable() {
    let fixture = Fixture::new();
    let process = coins(&fixture, 1);
    let (address, script) = new_address(&process, "");
    let old = spend_one_input(&fixture, &process, &script);
    let old_tx = sent(&fixture, &old);
    let new = st(&bump(&process, &old, ""), "txid");
    fixture.chain.deliver();
    let safe = |txid: &str, confirmations: u32| -> usize {
        let unspent = done(
            &process,
            "listunspent",
            &format!("[{confirmations}, 9999999, [], false]"),
        );
        unspent
            .values()
            .iter()
            .filter(|coin| st(coin, "txid") == txid)
            .count()
    };
    assert_eq!(safe(&new, 0), 0);

    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&old_tx));
    fixture.chain.deliver();
    assert_eq!(
        refused(&process, "abandontransaction", &format!("[{new:?}]")),
        "-5: Transaction not eligible for abandonment"
    );
    fixture.chain.disconnect(1, true);
    fixture.chain.deliver();
    done(&process, "abandontransaction", &format!("[{new:?}]"));
    let info = done(&process, "gettransaction", &format!("[{new:?}]"));
    for detail in at(&info, "details").get_values().unwrap() {
        if st(detail, "category") == "send" {
            assert_eq!(js(detail, "abandoned"), "true");
        }
    }
    assert!(!is_sent(&fixture, &new) && is_sent(&fixture, &old));
    assert_eq!(safe(&old, 0), 0);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&old_tx));
    fixture.chain.deliver();
    assert_eq!(safe(&old, 0), 2);
    let unspent = done(
        &process,
        "listunspent",
        &format!("[0, 9999999, [{address:?}]]"),
    );
    assert_eq!(len(&unspent), 1);
}

/// `core:test/functional/wallet_bumpfee.py:783-832`.
#[test]
fn rates_of_replacements() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, OPTIONS);
    fund(&fixture, &process, &[60 * COIN / 2, 60 * COIN / 2]);
    let outputs: Vec<String> = (0..50)
        .map(|_| format!("{{{:?}: 1}}", new_address(&process, "").0))
        .collect();
    let result = done(
        &process,
        "send",
        &format!("[[{}], null, null, 5]", outputs.join(",")),
    );
    let txid = st(&result, "txid");
    let tx = sent(&fixture, &txid);
    let size = virtual_size_of(&tx) - 31 * (i64::try_from(tx.outputs.len()).unwrap() - 1);
    let min_fee = fee_of(&process, &txid) + FeeRate::from_sat_per_kvb(100).fee(int(size));
    // A thousandth of a satoshi per vbyte, rounded up to be on the safe side.
    let rate = (min_fee * 1000 + size - 1) / size + 1;
    let to = new_address(&process, "").0;
    let options = |rate: i64| {
        format!(
            "\"fee_rate\": {}.{:03}, \"outputs\": [{{{to:?}: 49}}]",
            rate / 1000,
            rate % 1000
        )
    };
    let error = refused_bump(&process, &txid, &options(rate - 1000));
    assert!(error.starts_with("-8: Insufficient total fee"), "{error}");
    bump(&process, &txid, &options(rate));

    let fixture = Fixture::new();
    let process = wallet_with(&fixture, OPTIONS);
    fund(&fixture, &process, &[2 * COIN]);
    let to = foreign_address(9);
    let result = done(
        &process,
        "send",
        &format!("[[{{{to:?}: 1}}], null, null, 2]"),
    );
    let txid = st(&result, "txid");
    for rate in ["1", "2", "2.09"] {
        let error = refused_bump(&process, &txid, &format!("\"fee_rate\": {rate}"));
        assert!(error.starts_with("-8: Insufficient total fee"), "{error}");
    }
    bump(&process, &txid, "\"fee_rate\": 2.1");
}

/// A replacement that nobody takes is kept, and its transaction is marked.
#[test]
fn a_replacement_that_is_not_taken_is_kept() {
    let fixture = Fixture::new();
    let process = coins(&fixture, 1);
    let old = spend_one_input(&fixture, &process, &foreign(9));
    fixture.chain.refuse("insufficient fee");
    let bumped = bump(&process, &old, "");
    assert_eq!(js(&bumped, "errors"), "[]");
    let new = st(&bumped, "txid");
    assert!(is_sent(&fixture, &old) && !is_sent(&fixture, &new));
    let info = done(&process, "gettransaction", &format!("[{new:?}]"));
    assert_eq!(st(&info, "replaces_txid"), old);
    let info = done(&process, "gettransaction", &format!("[{old:?}]"));
    assert_eq!(st(&info, "replaced_by_txid"), new);

    // Without a node there is none.
    fixture.chain.away.store(true, Ordering::Relaxed);
    assert!(call(&process, "bumpfee", &format!("[{new:?}]")).is_err());
}

/// `spec/03b` WT-608: the value and the script of each input are the wallet's record of the coin, whatever the node says
/// of them. That the coin is there is the node's to say (`descendants`).
#[test]
fn values_of_inputs_are_the_wallets() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[]);
    let funding = fund(&fixture, &process, &[100_000]);
    let record = funding[0].outputs[0].clone();
    let old = spend_one_input(&fixture, &process, &foreign(9));
    let old_tx = sent(&fixture, &old);
    let coin = old_tx.inputs[0].prevout;
    assert!(coin == out(&funding[0], 0));
    // The node says that the coin has a bitcoin more, and that it pays somebody else.
    fixture.chain.misreport(
        coin,
        TxOut {
            value: record.value + COIN,
            script_pub_key: foreign(7),
        },
    );

    // The fee of the record, 1000 satoshis, and its rate with the increment.
    let mut rate = FeeRate::from_fee(1000, int(virtual_size_of(&old_tx)));
    rate += FeeRate::from_sat_per_kvb(5001);
    let psbt = done(&process, "psbtbumpfee", &format!("[{old:?}]"));
    let bumped = bump(&process, &old, "");
    for result in [&psbt, &bumped] {
        assert_eq!(satoshis(result, "origfee"), 1000);
        assert_eq!(satoshis(result, "fee"), rate.fee(141));
    }
    // The signer is given the record's output.
    let decoded = decode_base64_psbt(&st(&psbt, "psbt")).unwrap();
    let input = &decoded.inputs[0];
    assert!(input.non_witness_utxo.is_some() || !input.witness_utxo.is_null());
    assert!(input.witness_utxo.is_null() || input.witness_utxo == record);
    if let Some(parent) = &input.non_witness_utxo {
        assert!(parent.outputs[0] == record);
    }
    // The replacement spends the coin, and pays out what the record says it has.
    let new = sent(&fixture, &st(&bumped, "txid"));
    assert_eq!(spends(&new), [coin]);
    let paid: i64 = new.outputs.iter().map(|output| output.value).sum();
    assert_eq!(paid + satoshis(&bumped, "fee"), record.value);
}

/// A transaction of ours in the mempool that spends a coin of ours, of 100000 satoshis, and a coinbase of somebody else's.
/// They are paid, we take the change, and the fee is 1000 satoshis. With it, the coin of somebody else's.
fn with_a_foreign_input(fixture: &Fixture, process: &Process) -> (Transaction, OutPoint) {
    let funding = fund(fixture, process, &[100_000]);
    let theirs = fixture.chain.mine(&foreign(2), &[]);
    fixture.chain.deliver();
    let coin = out(&theirs, 0);
    let mut old = tx(
        &[out(&funding[0], 0), coin],
        &[(50 * COIN, foreign(9)), (99_000, change_script(process))],
    );
    for input in &mut old.inputs {
        input.sequence = 0xffff_fffd;
        input.witness = vec![vec![0; 71], vec![2; 33]];
    }
    fixture.chain.add_to_mempool(&old);
    fixture.chain.deliver();
    (old, coin)
}

/// The fee that the replacement of [`with_a_foreign_input`] which `psbtbumpfee` gives really pays: what the two coins
/// have, less what it pays out. The wallet has no other coin to add.
fn really_paid(old: &Transaction, bumped: &Value) -> i64 {
    let new = decode_base64_psbt(&st(bumped, "psbt"))
        .unwrap()
        .unsigned_tx()
        .unwrap();
    assert_eq!(new.inputs.len(), 2);
    assert!(spends(old).iter().all(|one| spends(&new).contains(one)));
    let paid: i64 = new.outputs.iter().map(|output| output.value).sum();
    100_000 + 50 * COIN - paid
}

/// The node says that `coin` is this many satoshis more than it is (fewer, if negative).
fn misstate(fixture: &Fixture, coin: OutPoint, by: i64) {
    fixture.chain.misreport(
        coin,
        TxOut {
            value: 50 * COIN + by,
            script_pub_key: foreign(2),
        },
    );
}

/// `spec/03b` WT-608: a node that understates an input the wallet has no record of. Valued by the node, the replacement
/// would pay what the node leaves out as fee, past the fee it says and past `-maxtxfee`. It is valued by the transaction
/// that made it.
#[test]
fn a_foreign_input_the_node_understates() {
    const MAX_TX_FEE: i64 = 10_000;
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK, ("-maxtxfee", "0.0001")]);
    let (old, coin) = with_a_foreign_input(&fixture, &process);
    let txid = old.txid().to_string();
    misstate(&fixture, coin, -40_000);

    let bumped = done(&process, "psbtbumpfee", &format!("[{txid:?}]"));
    let fee = satoshis(&bumped, "fee");
    let paid = really_paid(&old, &bumped);
    assert!(paid <= MAX_TX_FEE, "it pays {paid} and says {fee}");
    assert_eq!(paid, fee);
    assert_eq!(satoshis(&bumped, "origfee"), 1000);
    // The PSBT is filled from the wallet alone, as Core fills it: nothing for the foreign input.
    let psbt = decode_base64_psbt(&st(&bumped, "psbt")).unwrap();
    let new = psbt.unsigned_tx().unwrap();
    let at = new
        .inputs
        .iter()
        .position(|input| input.prevout == coin)
        .unwrap();
    assert!(psbt.inputs[at].witness_utxo.is_null() && psbt.inputs[at].non_witness_utxo.is_none());
}

/// `spec/03b` WT-608: a node that overstates an input the wallet has no record of. `bumpfee` refuses a transaction with
/// such an input before any fee, as Core does. `psbtbumpfee` values it by the transaction that made it: the old fee is
/// the one paid, and the replacement is the one an honest node gets.
#[test]
fn a_foreign_input_the_node_overstates() {
    const MAX_TX_FEE: i64 = 10_000;
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK, ("-maxtxfee", "0.0001")]);
    let (old, coin) = with_a_foreign_input(&fixture, &process);
    let txid = old.txid().to_string();
    let psbt_bump = || done(&process, "psbtbumpfee", &format!("[{txid:?}]"));

    let honest = psbt_bump();
    assert_eq!(satoshis(&honest, "origfee"), 1000);
    let fee = satoshis(&honest, "fee");
    assert!(fee < MAX_TX_FEE);
    assert_eq!(really_paid(&old, &honest), fee);

    for by in [50_000, 5_000] {
        misstate(&fixture, coin, by);
        assert_eq!(
            refused_bump(&process, &txid, ""),
            "-4: Transaction contains inputs that don't belong to this wallet"
        );
        let bumped = psbt_bump();
        assert_eq!(satoshis(&bumped, "origfee"), 1000, "{by}");
        assert_eq!(satoshis(&bumped, "fee"), fee, "{by}");
        assert_eq!(really_paid(&old, &bumped), fee, "{by}");
    }
}

/// `spec/03b` WT-608: an input the wallet has no record of, whose transaction the node does not give, or gives another
/// for. The bump is refused as Core refuses a preselected input it has no output for, and is not made on the word of
/// `gettxout`. `bumpfee` refuses it before, for an input that is not the wallet's.
#[test]
fn a_foreign_input_whose_transaction_is_withheld() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK, ("-maxtxfee", "0.0001")]);
    let (old, coin) = with_a_foreign_input(&fixture, &process);
    let txid = old.txid().to_string();
    let short: String = coin.txid.to_string().chars().take(10).collect();
    let not_found = format!(
        "-4: Unable to create transaction. Not found pre-selected input COutPoint({short}, {})",
        coin.index
    );

    fixture.chain.withhold(coin.txid);
    assert_eq!(
        refused(&process, "psbtbumpfee", &format!("[{txid:?}]")),
        not_found
    );
    assert_eq!(
        refused_bump(&process, &txid, ""),
        "-4: Transaction contains inputs that don't belong to this wallet"
    );
    fixture
        .chain
        .substitute(coin.txid, tx(&[coin], &[(COIN, foreign(3))]));
    assert_eq!(
        refused(&process, "psbtbumpfee", &format!("[{txid:?}]")),
        not_found
    );
}

/// A bump pays nothing for a parent that the wallet has in a block, whatever the node says of it (`spec/03b` WT-423).
#[test]
fn a_bump_pays_for_no_parent_of_a_block() {
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, OPTIONS);
    let parents = fund(&fixture, &process, &[100_000]);
    let old = spend_one_input(&fixture, &process, &foreign(9));
    // The wallet does not hear that the node has the parent in its mempool.
    fixture.chain.stop_notifications();
    fixture.chain.add_to_mempool(&parents[0]);
    let bumped = bump(&process, &old, "\"fee_rate\": 60");
    let new = sent(&fixture, &st(&bumped, "txid"));
    assert_eq!(satoshis(&bumped, "fee"), fee_at(&new, 60_000));
}

/// `spec/03b` WT-610, and the incremental relay fee of WT-507: the mempool minimum and the incremental relay fee a bump
/// is held to are the node's, capped at `-rbwmaxfeerate`. The cap never raises a floor.
#[test]
fn floors_of_a_bump_are_capped() {
    // A ceiling of 50 sat/vB, and a node that says 2 BTC/kvB of both.
    const CEILING: i64 = 50_000;
    const INFLATED: i64 = 200_000_000;
    let fixture = Fixture::new();
    let process = wallet_with(&fixture, &[FALLBACK, ("-rbwmaxfeerate", "0.0005")]);
    fund(&fixture, &process, &[100_000; 3]);
    fixture.chain.policy(|policy| {
        policy.mempool_min_fee = INFLATED;
        policy.incremental_fee = INFLATED;
    });
    let warned = |what: &str| {
        fixture.lines.count(&format!(
            "The node reported a {what} of {INFLATED} sat/kvB, above the -rbwmaxfeerate ceiling of {CEILING}; using the ceiling"
        ))
    };

    // With a rate: under the capped mempool minimum it is refused, with the capped minimum in the text.
    let old = spend_one_input(&fixture, &process, &foreign(9));
    assert_eq!(
        refused_bump(&process, &old, "\"fee_rate\": 40"),
        "-4: New fee rate (0.0004) is lower than the minimum fee rate (0.0005) to get into the mempool -- "
    );
    // Above it the old fee and the capped increment for the size are paid, and the replacement is made.
    let bumped = bump(&process, &old, "\"fee_rate\": 60");
    fixture.chain.deliver();
    let new = sent(&fixture, &st(&bumped, "txid"));
    assert_eq!(satoshis(&bumped, "fee"), fee_at(&new, 60_000));
    assert!(warned("mempoolminfee") > 0);
    assert!(warned("incrementalrelayfee") > 0);

    // Without a rate: the old rate, one satoshi for what was rounded, and the capped increment, which is more than
    // the wallet's 5 sat/vB and than the capped mempool minimum.
    let old = spend_one_input(&fixture, &process, &foreign(9));
    let mut rate = FeeRate::from_fee(1000, int(virtual_size_of(&sent(&fixture, &old))));
    rate += FeeRate::from_sat_per_kvb(1 + CEILING);
    let bumped = bump(&process, &old, "");
    fixture.chain.deliver();
    assert_eq!(satoshis(&bumped, "fee"), rate.fee(141));

    // Under the ceiling the node's minimum stands.
    fixture
        .chain
        .policy(|policy| policy.mempool_min_fee = CEILING / 5);
    let old = spend_one_input(&fixture, &process, &foreign(9));
    assert_eq!(
        refused_bump(&process, &old, "\"fee_rate\": 9"),
        "-4: New fee rate (0.00009) is lower than the minimum fee rate (0.0001) to get into the mempool -- "
    );
}

/// The mempool minimum of a node with the user's own `-minrelaytxfee` holds for a bump also above `-rbwmaxfeerate`: the
/// replacement would be refused under it.
#[test]
fn the_users_own_floor_of_a_bump_is_not_capped() {
    let fixture = Fixture::new();
    // 60 sat/vB of the user's, over a ceiling of 50 sat/vB.
    let process = wallet_with(
        &fixture,
        &[
            FALLBACK,
            ("-rbwmaxfeerate", "0.0005"),
            ("-minrelaytxfee", "0.0006"),
        ],
    );
    fund(&fixture, &process, &[100_000; 3]);
    let old = spend_one_input(&fixture, &process, &foreign(9));
    fixture
        .chain
        .policy(|policy| policy.mempool_min_fee = 60_000);
    assert_eq!(
        refused_bump(&process, &old, "\"fee_rate\": 55"),
        "-4: New fee rate (0.00055) is lower than the minimum fee rate (0.0006) to get into the mempool -- "
    );
    let bumped = bump(&process, &old, "\"fee_rate\": 70");
    fixture.chain.deliver();
    let new = sent(&fixture, &st(&bumped, "txid"));
    assert_eq!(satoshis(&bumped, "fee"), fee_at(&new, 70_000));
    assert_eq!(fixture.lines.count("The node reported"), 0);
}
