//! What memory has and the file has not: a full disk, and a node that does not answer, while a wallet changes (`spec/04`
//! CS-029).

use std::sync::atomic::Ordering;

use rbw_keys::{OutPoint, Transaction, Txid};
use rbw_walletdb::wallet_tx::TxState;

use super::spend_rpc::{foreign_address, rich};
use super::{COIN, Fixture, done, js, len, new_address, refused, string, text};
use crate::chain::{BlockInfo, TxBroadcast};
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

/// A block leaves the chain while the node is away: the wallet stands at the one before it, as its follower does, and what
/// it could not write down goes with the next block, though that has nothing for it.
#[test]
fn a_block_leaves_the_chain_while_the_node_is_away() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let payments = payments(&process);
    fixture.chain.mine(&foreign(1), &payments);
    fixture.chain.deliver();
    assert_eq!(text(&process, "getbalance", "[]"), "6.00000000");
    let (hash, height) = fixture.chain.tip();
    let below = fixture.chain.hash_at(usize::try_from(height - 1).unwrap());
    let wallet = process.wallet().unwrap();
    // Not older than the wallet, or it would pass it over.
    let time = wallet.birth_time();
    let block = BlockInfo {
        hash,
        prev_hash: Some(below),
        height,
        transactions: &[],
        time,
        chain_time_max: time,
    };
    let stands = || {
        let guard = wallet.lock();
        (
            guard.state.last_block_hash(),
            guard.state.last_block_height(),
        )
    };
    fixture.chain.away.store(true, Ordering::Relaxed);
    let told = wallet.block_disconnected(&block);
    fixture.chain.away.store(false, Ordering::Relaxed);
    assert_eq!(told, Ok(()));
    assert_eq!(stands(), (below, height - 1));
    let due = "The best block could not be written";
    assert_eq!(fixture.lines.count(due), 1);
    assert_eq!(text(&process, "getbalance", "[]"), "0.00000000");
    // The record is that of the block which left, until another one comes.
    let is_due = || wallet.lock().state.best_block_is_due;
    assert!(is_due());
    wallet.block_connected(&block).unwrap();
    assert!(!is_due());
    assert_eq!(fixture.lines.count(due), 1);
    drop(wallet);
    process.stop();
}

/// The record of the best block cannot be written, and nothing else is wrong: the wallet goes on, tries it again with the
/// next block, and gives a backup, which says where it stands.
#[test]
fn a_best_block_that_cannot_be_written() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let wallet = process.wallet().unwrap();
    let is_due = || wallet.lock().state.best_block_is_due;
    let line = "The best block could not be written";
    let next = |fails: bool| {
        fixture.chain.mine(&foreign(1), &[]);
        WRITES_FAIL.set(fails);
        let told = fixture.chain.try_deliver();
        WRITES_FAIL.set(false);
        assert!(told.is_ok(), "{told:?}");
        assert_eq!(wallet.lock().state.last_block_hash(), fixture.chain.tip().0);
    };
    // None of these blocks has anything for the wallet, so the record would wait.
    next(true);
    assert!(!is_due());
    wallet.lock().state.best_block_is_due = true;
    next(true);
    assert!(is_due());
    assert_eq!(fixture.lines.count(line), 1);
    WRITES_FAIL.set(true);
    let path = fixture.dir.path().join("copy.dat").display().to_string();
    done(&process, "backupwallet", &format!("[{path:?}]"));
    WRITES_FAIL.set(false);
    let why = "The wallet file takes no writes: the last block that the backup knows is";
    assert_eq!(fixture.lines.count(why), 1);
    next(false);
    assert!(!is_due());
    assert_eq!(fixture.lines.count(line), 1);
    assert!(!process.is_broken());
    drop(wallet);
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
