//! The RPCs that spend, on a chain that is played. Expected texts and numbers are Core's, from its functional tests where a line of them is
//! named.

use std::sync::atomic::Ordering;

use rbw_ipc::WalletOption;
use rbw_json::Value;
use rbw_keys::{Script, Transaction, Txid};

use super::{COIN, Fixture, at, call, done, js, len, new_address, refused, script_of, st, string};
use crate::chain::Chain;
use crate::played::{foreign, out, tx};
use crate::policy::{int, virtual_size_of};
use crate::process::Process;

/// What Core's functional tests start their nodes with: 20 satoshis per virtual byte.
pub(super) const FALLBACK: (&str, &str) = ("-fallbackfee", "0.0002");

/// Somebody else's address.
pub(super) fn foreign_address(n: u8) -> String {
    let (_, destination) = rbw_keys::extract_destination(&foreign(n));
    rbw_keys::key_io::encode_destination(&destination, &rbw_keys::params::REGTEST)
}

/// A process with a new wallet and these options.
pub(super) fn wallet_with(fixture: &Fixture, options: &[(&str, &str)]) -> Process {
    wallet_with_made(fixture, options).0
}

/// [`wallet_with`], and the reply to its `createwallet`.
pub(super) fn wallet_with_made(fixture: &Fixture, options: &[(&str, &str)]) -> (Process, Value) {
    fixture.chain.relay_min_fee.store(100, Ordering::Relaxed);
    let mut config = fixture.config();
    for (name, value) in options {
        config.options.push(WalletOption {
            name: (*name).to_owned(),
            value: value.as_bytes().to_vec(),
        });
    }
    let process = fixture.process_with(config);
    let made = done(&process, "createwallet", r#"["w"]"#);
    (process, made)
}

/// Coins of these values to a new address each, confirmed.
pub(super) fn fund(fixture: &Fixture, process: &Process, values: &[i64]) -> Vec<Transaction> {
    let txs: Vec<Transaction> = values
        .iter()
        .map(|value| {
            let (_, script) = new_address(process, "");
            receive(fixture, &script, *value)
        })
        .collect();
    fixture.chain.mine(&foreign(1), &txs);
    fixture.chain.deliver();
    txs
}

/// A transaction of somebody's that pays this, from a coin of the chain that only it spends.
pub(super) fn receive(fixture: &Fixture, script: &Script, value: i64) -> Transaction {
    let coinbase = fixture.chain.mine(&foreign(2), &[]);
    fixture.chain.deliver();
    tx(
        &[out(&coinbase, 0)],
        &[
            (value, script.clone()),
            (50 * COIN - value - 1000, foreign(2)),
        ],
    )
}

/// A wallet on Core's usual options, with these coins.
pub(super) fn rich(fixture: &Fixture, values: &[i64]) -> Process {
    let process = wallet_with(fixture, &[FALLBACK]);
    fund(fixture, &process, values);
    process
}

/// The transaction with a txid, from the mempool.
pub(super) fn sent(fixture: &Fixture, txid: &str) -> Transaction {
    let mempool = fixture.chain.mempool();
    mempool
        .into_iter()
        .find(|tx| tx.txid().to_string() == txid)
        .expect("a transaction of the mempool")
}

/// What it pays at a rate, in satoshis per 1000 virtual bytes.
pub(super) fn fee_at(tx: &Transaction, rate: i64) -> i64 {
    let size = int(virtual_size_of(tx));
    rbw_coinselect::FeeRate::from_sat_per_kvb(rate).fee(size)
}

/// `assert_fee_amount` (`core:test/functional/test_framework/util.py:60-69`): the fee is at least the one of the rate, and the
/// wallet's estimate of the size may be two bytes over, as a signature is sized before it is ground.
#[track_caller]
pub(super) fn assert_fee_amount(fee: i64, tx: &Transaction, rate: i64) {
    let size = int(virtual_size_of(tx));
    let rate = rbw_coinselect::FeeRate::from_sat_per_kvb(rate);
    assert!(fee >= rate.fee(size), "fee {fee} below {}", rate.fee(size));
    assert!(
        fee <= rate.fee(size + 2),
        "fee {fee} above {}",
        rate.fee(size + 2)
    );
}

/// The fee of a transaction of the wallet's, from `gettransaction`.
pub(super) fn fee_of(process: &Process, txid: &str) -> i64 {
    let fee = js(
        &done(process, "gettransaction", &format!("[{txid:?}]")),
        "fee",
    );
    -rbw_coreutil::parse_fixed_point(&fee, 8).unwrap()
}

pub(super) fn value_to(tx: &Transaction, script: &Script) -> Option<i64> {
    tx.outputs
        .iter()
        .find(|output| output.script_pub_key == *script)
        .map(|output| output.value)
}

#[test]
fn sendtoaddress() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[20 * COIN, 30 * COIN]);
    let to = foreign_address(9);
    let txid = string(
        &process,
        "sendtoaddress",
        &format!(r#"[{to:?}, 10, "a comment", "somebody"]"#),
    );
    let tx = sent(&fixture, &txid);
    assert_eq!(tx.outputs.len(), 2);
    assert_eq!(value_to(&tx, &foreign(9)), Some(10 * COIN));
    assert_fee_amount(fee_of(&process, &txid), &tx, 20_000);
    // The wallet's default is to signal replaceability, and the lock time is against fee sniping.
    assert_eq!(tx.inputs[0].sequence, 0xffff_fffd);
    let height = u32::try_from(fixture.chain.tip().1).unwrap();
    assert!(tx.lock_time <= height && tx.lock_time + 100 > height);
    let info = done(&process, "gettransaction", &format!("[{txid:?}]"));
    assert_eq!(st(&info, "comment"), "a comment");
    assert_eq!(st(&info, "to"), "somebody");
    assert_eq!(js(&info, "trusted"), "true");
    assert_eq!(
        fixture
            .lines
            .count("CommitTransaction:\nCTransaction(hash="),
        1
    );
    assert!(!fixture.lines.public().contains("CTxIn("));
    assert_eq!(fixture.lines.count("Coin Selection: Algorithm:"), 2);
    assert_eq!(fixture.lines.count("Fee non-grouped = "), 1);

    // The change is spendable before it is confirmed, what others pay is not.
    let (_, script) = new_address(&process, "");
    let theirs = receive(&fixture, &script, COIN);
    fixture.chain.add_to_mempool(&theirs);
    fixture.chain.deliver();
    assert_eq!(len(&done(&process, "listunspent", "[]")), 1);
    let unspent = done(&process, "listunspent", "[0]");
    assert_eq!(len(&unspent), 3);
    for (index, coin) in unspent.values().iter().enumerate() {
        let safe = st(coin, "txid") != theirs.txid().to_string();
        assert_eq!(js(coin, "safe"), safe.to_string(), "{index}");
    }
    assert_eq!(
        len(&done(&process, "listunspent", "[0, 9999999, [], false]")),
        2
    );

    // Verbose: why the fee is what it is (`core:test/functional/wallet_basic.py:590`).
    let verbose = done(
        &process,
        "sendtoaddress",
        &format!("[{to:?}, 1, null, null, null, null, null, null, null, null, true]"),
    );
    assert_eq!(st(&verbose, "fee_reason"), "Fallback fee");
    sent(&fixture, &st(&verbose, "txid"));
}

#[test]
fn what_sendtoaddress_refuses() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[COIN]);
    let to = foreign_address(9);
    for (params, text) in [
        (format!("[{to:?}, 2]"), "-6: Insufficient funds"),
        (
            format!("[{to:?}, 1]"),
            "-6: The total exceeds your balance when the 0.0000084 transaction fee is included.",
        ),
        (
            format!("[{to:?}, 0.00000001]"),
            "-6: Transaction amount too small",
        ),
        (format!("[{to:?}, -1]"), "-3: Amount out of range"),
        (
            r#"["nothing", 1]"#.to_owned(),
            "-5: Invalid Bitcoin address: nothing",
        ),
        (
            format!("[{to:?}, 1, null, null, null, null, null, null, true]"),
            "-4: wallet does not have the \"avoid reuse\" feature enabled",
        ),
        (
            format!("[{to:?}, 1, null, null, null, null, 0]"),
            "-8: Invalid conf_target, must be between 1 and 1008",
        ),
        (
            format!("[{to:?}, 1, null, null, null, null, 1009]"),
            "-8: Invalid conf_target, must be between 1 and 1008",
        ),
        (
            format!("[{to:?}, 1, null, null, null, null, null, \"foo\"]"),
            "-8: Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"",
        ),
        (
            format!("[{to:?}, 1, null, null, null, null, 6, null, null, 1]"),
            "-8: Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
        ),
        (
            format!("[{to:?}, 1, null, null, null, null, null, \"economical\", null, 1]"),
            "-8: Cannot specify both estimate_mode and fee_rate",
        ),
        (
            format!("[{to:?}, 1, null, null, null, null, null, null, null, 0.0001]"),
            "-3: Invalid amount",
        ),
        (
            format!("[{to:?}, 1, null, null, null, null, null, null, null, -1]"),
            "-3: Amount out of range",
        ),
        (
            format!("[{to:?}, 1, null, null, null, null, null, null, null, 0]"),
            "-6: Fee rate (0.000 sat/vB) is lower than the minimum fee rate setting (1.000 sat/vB).\nConsider modifying -mintxfee (1.000 sat/vB) or -minrelaytxfee (0.100 sat/vB).",
        ),
    ] {
        assert_eq!(
            refused(&process, "sendtoaddress", &params),
            text,
            "{params}"
        );
    }
    assert!(fixture.chain.mempool().is_empty());

    // Without a fallback fee.
    let fixture = Fixture::new();
    let process = fixture.wallet();
    fund(&fixture, &process, &[COIN]);
    assert_eq!(
        refused(&process, "sendtoaddress", &format!("[{to:?}, 0.5]")),
        "-6: Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee."
    );
    fixture.chain.policy(|policy| {
        policy.estimate = Some(|target, conservative| {
            (target == 6).then_some(if conservative { 9000 } else { 8000 })
        })
    });
    // Economical, as the transaction is replaceable (`core:src/wallet/fees.cpp:53-58`).
    let txid = string(&process, "sendtoaddress", &format!("[{to:?}, 0.5]"));
    assert_eq!(
        fee_of(&process, &txid),
        fee_at(&sent(&fixture, &txid), 8000)
    );
}

#[test]
fn a_transaction_that_is_not_taken_is_kept() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[COIN, COIN, COIN]);
    let to = foreign_address(9);
    let send = || string(&process, "sendtoaddress", &format!("[{to:?}, 0.5]"));
    fixture.chain.refuse("too-long-mempool-chain");
    let txid = send();
    assert!(fixture.chain.mempool().is_empty());
    assert_eq!(
        fixture.lines.count(
            "CommitTransaction(): Transaction cannot be broadcast immediately, too-long-mempool-chain"
        ),
        1
    );
    let info = done(&process, "gettransaction", &format!("[{txid:?}]"));
    assert_eq!(js(&info, "confirmations"), "0");
    // Its coin is spent, and its change is not trusted.
    assert_eq!(len(&done(&process, "listunspent", "[0]")), 2);

    // Not broadcast at all.
    let config = || {
        let mut config = fixture.config();
        for (name, value) in [FALLBACK, ("-walletbroadcast", "0")] {
            config.options.push(WalletOption {
                name: name.to_owned(),
                value: value.as_bytes().to_vec(),
            });
        }
        config
    };
    done(&process, "unloadwallet", r#"["w"]"#);
    let process = fixture.process_with(config());
    done(&process, "loadwallet", r#"["w"]"#);
    let txid = string(&process, "sendtoaddress", &format!("[{to:?}, 0.5]"));
    let parsed = Txid::from_hex(&txid).unwrap();
    assert_eq!(fixture.chain.is_in_mempool(&parsed), Ok(false));
    done(&process, "gettransaction", &format!("[{txid:?}]"));

    // Without a node nothing is selected, and nothing lost.
    fixture.chain.away.store(true, Ordering::Relaxed);
    assert!(call(&process, "sendtoaddress", &format!("[{to:?}, 0.5]")).is_err());
    fixture.chain.away.store(false, Ordering::Relaxed);
    let unspent = done(&process, "listunspent", "[]");
    assert_eq!(len(&unspent), 1);
    assert_eq!(js(at(&unspent, "0"), "amount"), "1.00000000");
    let _ = script_of(&process, &to);
}
