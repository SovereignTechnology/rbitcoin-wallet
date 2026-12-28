//! What memory has and the file has not: a full disk, and a node that does not answer, while a wallet changes (`spec/04`
//! CS-029).

use std::sync::atomic::Ordering;

use rbw_keys::{OutPoint, Transaction, Txid};
use rbw_walletdb::wallet_tx::TxState;

use super::spend_rpc::{foreign_address, rich};
use super::{COIN, Fixture, done, js, len, new_address, refused, string, text};
use crate::chain::TxBroadcast;
use crate::error::WalletError;
use crate::played::{foreign, tx};
use crate::process::Process;
use crate::transaction::WRITES_FAIL;

/// The process ended without a word to its wallet, and the next one opened the file.
fn next_process(fixture: &Fixture, process: Process) -> Process {
    drop(process);
    let next = fixture.process();
    done(&next, "loadwallet", r#"["w"]"#);
    next
}

/// Payments of one, two and three coins to the wallet, from somebody else.
fn payments(process: &Process) -> Vec<Transaction> {
    (1u8..=3)
        .map(|n| {
            let (_, script) = new_address(process, "");
            let coin = OutPoint {
                txid: Txid([n; 32]),
                index: 0,
            };
            tx(&[coin], &[(i64::from(n) * COIN, script)])
        })
        .collect()
}

/// The wallet asks nothing of the node between the first and the last transaction of a block: it has the whole block,
/// with its time, also when the node went away right after it was read.
#[test]
fn a_block_is_taken_whole_while_the_node_is_away() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let payments = payments(&process);
    fixture.chain.mine(&foreign(1), &payments);
    fixture.chain.away.store(true, Ordering::Relaxed);
    fixture.chain.deliver();
    fixture.chain.away.store(false, Ordering::Relaxed);
    assert_eq!(
        fixture.lines.count("The best block could not be written"),
        1
    );
    assert_eq!(text(&process, "getbalance", "[]"), "6.00000000");
    for payment in &payments {
        let got = done(
            &process,
            "gettransaction",
            &format!(r#"["{}"]"#, payment.txid()),
        );
        assert_eq!(js(&got, "confirmations"), "1");
        assert_eq!(js(&got, "time"), js(&got, "blocktime"));
    }
    assert!(!process.is_broken());
    // The file stands at an older block, and the next process reads on from there.
    let process = next_process(&fixture, process);
    assert_eq!(text(&process, "getbalance", "[]"), "6.00000000");
    process.stop();
}

/// A block of which something could not be written ends the process, and the next one reads the block again.
#[test]
fn a_block_that_cannot_be_written() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    fixture.chain.mine(&foreign(1), &payments(&process));
    WRITES_FAIL.set(true);
    let told = fixture.chain.try_deliver();
    WRITES_FAIL.set(false);
    assert!(matches!(told, Err(WalletError::Fatal(_))));
    let process = next_process(&fixture, process);
    assert_eq!(text(&process, "getbalance", "[]"), "6.00000000");
    process.stop();
}

/// A payment that could not be written is not sent: not by the call, not in the moment that the process still has, and not
/// by the next one.
#[test]
fn a_payment_that_cannot_be_written() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[COIN, COIN]);
    let before = text(&process, "listunspent", "[]");
    let pay = format!("[{:?}, 0.5]", foreign_address(9));
    let wallet = process.wallet().unwrap();
    WRITES_FAIL.set(true);
    assert_eq!(
        refused(&process, "sendtoaddress", &pay),
        "-1: Internal error: The payment could not be written to the wallet file. It was not sent, and it will not be. The wallet is closed and has to be loaded again"
    );
    WRITES_FAIL.set(false);
    assert!(process.is_broken());
    assert!(
        refused(&process, "sendtoaddress", &pay).starts_with("-4: The wallet has to be loaded")
    );
    wallet
        .resubmit_wallet_transactions(TxBroadcast::MempoolAndBroadcastToAll, true)
        .unwrap();
    assert!(fixture.chain.mempool().is_empty());
    drop(wallet);

    let process = next_process(&fixture, process);
    assert_eq!(text(&process, "listunspent", "[]"), before);
    process
        .wallet()
        .unwrap()
        .resubmit_wallet_transactions(TxBroadcast::MempoolAndBroadcastToAll, true)
        .unwrap();
    assert!(fixture.chain.mempool().is_empty());
    process.stop();
}

/// A payment that is given up and not written down as such is there again after the next load, and the call says so.
#[test]
fn an_abandonment_that_cannot_be_written() {
    let fixture = Fixture::new();
    let process = rich(&fixture, &[COIN]);
    fixture.chain.refuse("not today");
    let txid = string(
        &process,
        "sendtoaddress",
        &format!("[{:?}, 0.5]", foreign_address(9)),
    );
    let abandon = format!("[{txid:?}]");
    WRITES_FAIL.set(true);
    assert_eq!(
        refused(&process, "abandontransaction", &abandon),
        "-1: Internal error: A transaction could not be written to the wallet file. The wallet is closed and has to be loaded again"
    );
    WRITES_FAIL.set(false);
    assert!(process.is_broken());
    // The load offers it to the mempool once more.
    fixture.chain.refuse("not today");
    let process = next_process(&fixture, process);
    let abandoned = |process: &Process| {
        process.wallet().unwrap().lock_and(|_, state| {
            state
                .ordered()
                .filter(|tx| tx.txid().to_string() == txid)
                .filter(|tx| matches!(tx.state, TxState::Inactive { abandoned: true }))
                .count()
        })
    };
    assert_eq!(abandoned(&process), 0);
    done(&process, "abandontransaction", &abandon);
    assert_eq!(abandoned(&process), 1);
    assert_eq!(len(&done(&process, "listunspent", "[]")), 1);
    process.stop();
}
