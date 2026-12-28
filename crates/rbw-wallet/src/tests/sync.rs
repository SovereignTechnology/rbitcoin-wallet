//! What a wallet makes of blocks, reorganizations and the mempool.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use rbw_ipc::WalletOption;
use rbw_keys::{OutPoint, Script, Transaction, Txid, params};
use rbw_walletdb::wallet_tx::{BlockHash, TxState};

use super::{
    COIN, Fixture, NOW, at, done, js, len, new_address, recorded, refused, script_of, st, string,
    text,
};
use crate::chain::{BlockInfo, OldBlocks, RemovalReason, TIMESTAMP_WINDOW, TxBroadcast};
use crate::played::{foreign, out, tx};
use crate::process::Process;
use crate::wallet::{TRUC_VERSION, Watched};

/// A coinbase of 50 coins to a new address, mature.
fn coin(fixture: &Fixture, process: &Process) -> Transaction {
    let (_, script) = new_address(process, "");
    let coinbase = fixture.chain.mine(&script, &[]);
    fixture.mine(100);
    coinbase
}

fn spend(coinbase: &Transaction, value: i64, script: &Script) -> Transaction {
    tx(&[out(coinbase, 0)], &[(value, script.clone())])
}

fn confirmations(process: &Process, txid: &Txid) -> String {
    let got = done(process, "gettransaction", &format!(r#"["{txid}"]"#));
    js(&got, "confirmations")
}

fn state(process: &Process, txid: &Txid) -> TxState {
    process
        .wallet()
        .unwrap()
        .lock_and(|_, state| state.wallet_tx(txid).unwrap().state)
}

#[test]
fn two_spends_in_two_chains() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let coinbase = coin(&fixture, &process);
    let one = spend(&coinbase, 49 * COIN, &foreign(3));
    let two = spend(&coinbase, 48 * COIN, &foreign(4));
    fixture.chain.add_to_mempool(&one);
    fixture.chain.deliver();
    assert_eq!(state(&process, &one.txid()), TxState::InMempool);
    // The other is in a block.
    fixture.chain.mine(&foreign(1), std::slice::from_ref(&two));
    fixture.mine(1);
    assert_eq!(confirmations(&process, &two.txid()), "2");
    assert_eq!(confirmations(&process, &one.txid()), "-2");
    assert!(matches!(
        state(&process, &one.txid()),
        TxState::BlockConflicted { .. }
    ));
    let got = done(
        &process,
        "gettransaction",
        &format!(r#"["{}"]"#, one.txid()),
    );
    assert_eq!(
        js(&got, "walletconflicts"),
        format!(r#"["{}"]"#, two.txid())
    );
    assert_eq!(
        refused(
            &process,
            "abandontransaction",
            &format!(r#"["{}"]"#, one.txid())
        ),
        "-5: Transaction not eligible for abandonment"
    );
    // Not any more.
    fixture.chain.disconnect(2, false);
    fixture.chain.deliver();
    assert_eq!(confirmations(&process, &one.txid()), "0");
    assert_eq!(confirmations(&process, &two.txid()), "0");
    assert_eq!(
        state(&process, &one.txid()),
        TxState::Inactive { abandoned: false }
    );
    // Now the first is.
    fixture.chain.mine(&foreign(1), std::slice::from_ref(&one));
    fixture.chain.deliver();
    assert_eq!(confirmations(&process, &one.txid()), "1");
    assert_eq!(confirmations(&process, &two.txid()), "-1");
}

/// CS-059: the node can list a transaction that one of its blocks has, and one that conflicts with it.
#[test]
fn a_confirmed_payment_that_the_mempool_still_lists() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let coinbase = coin(&fixture, &process);
    let (_, script) = new_address(&process, "");
    let mined = spend(&coinbase, 49 * COIN, &script);
    let lost = spend(&coinbase, 48 * COIN, &foreign(3));
    let unknown = spend(&coinbase, 47 * COIN, &foreign(4));
    fixture.chain.add_to_mempool(&lost);
    fixture.chain.deliver();
    assert_eq!(state(&process, &lost.txid()), TxState::InMempool);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&mined));
    fixture.mine(1);
    let as_the_block_says = || {
        assert_eq!(confirmations(&process, &mined.txid()), "2");
        assert_eq!(confirmations(&process, &lost.txid()), "-2");
        assert_eq!(text(&process, "getbalance", "[]"), "49.00000000");
        let wallet = process.wallet().unwrap();
        assert!(wallet.lock_and(|_, state| state.wallet_tx(&unknown.txid()).is_none()));
    };
    as_the_block_says();
    for listed in [&mined, &lost, &unknown] {
        fixture.chain.add_to_mempool(listed);
    }
    fixture.chain.deliver();
    as_the_block_says();
    // A wallet that is loaded goes through the whole mempool.
    done(&process, "unloadwallet", r#"["w"]"#);
    done(&process, "loadwallet", r#"["w"]"#);
    as_the_block_says();
    // One that leaves the mempool, too.
    fixture
        .chain
        .remove_from_mempool(&mined.txid(), RemovalReason::Expiry);
    fixture.chain.deliver();
    as_the_block_says();
    // Without the block it is as good as any other.
    fixture.chain.disconnect(2, true);
    fixture.chain.deliver();
    assert_eq!(state(&process, &mined.txid()), TxState::InMempool);
}

#[test]
fn a_reorganization_and_back() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (_, script) = new_address(&process, "");
    let coinbase = fixture.chain.mine(&script, &[]);
    fixture.mine(1);
    let (tip, height) = fixture.chain.tip();
    let below = fixture.chain.hash_at(usize::try_from(height - 1).unwrap());
    fixture.chain.disconnect(2, false);
    fixture.chain.deliver();
    // A coinbase that is in no block is abandoned.
    assert_eq!(
        state(&process, &coinbase.txid()),
        TxState::Inactive { abandoned: true }
    );
    let info = done(&process, "getwalletinfo", "[]");
    assert_eq!(js(&info, "lastprocessedblock.height"), "0");
    let list = done(&process, "listtransactions", "[]");
    assert_eq!(st(&list, "0.category"), "orphan");
    fixture.chain.reconnect(&below);
    fixture.chain.reconnect(&tip);
    fixture.chain.deliver();
    assert_eq!(confirmations(&process, &coinbase.txid()), "2");
    let info = done(&process, "getwalletinfo", "[]");
    assert_eq!(st(&info, "lastprocessedblock.hash"), tip.to_string());
}

#[test]
fn spends_in_the_mempool_of_others() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (_, script) = new_address(&process, "");
    let point = OutPoint {
        txid: Txid([1; 32]),
        index: 0,
    };
    // A payment to us, and one of the same coin that is not.
    let ours = tx(&[point], &[(COIN, script.clone())]);
    let other = tx(&[point], &[(COIN, foreign(5))]);
    fixture.chain.add_to_mempool(&ours);
    fixture.chain.deliver();
    fixture
        .chain
        .remove_from_mempool(&ours.txid(), RemovalReason::Replaced);
    fixture.chain.add_to_mempool(&other);
    fixture.chain.deliver();
    let got = |txid: Txid| done(&process, "gettransaction", &format!(r#"["{txid}"]"#));
    assert_eq!(
        js(&got(ours.txid()), "mempoolconflicts"),
        format!(r#"["{}"]"#, other.txid())
    );
    assert_eq!(text(&process, "getbalance", "[]"), "0.00000000");
    fixture
        .chain
        .remove_from_mempool(&other.txid(), RemovalReason::Expiry);
    fixture.chain.deliver();
    assert_eq!(js(&got(ours.txid()), "mempoolconflicts"), "[]");
    assert_eq!(
        state(&process, &ours.txid()),
        TxState::Inactive { abandoned: false }
    );
}

#[test]
fn touches_what_is_ours() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let coinbase = coin(&fixture, &process);
    let (_, script) = new_address(&process, "");
    let wallet = process.wallet().unwrap();
    let nothing = tx(
        &[OutPoint {
            txid: Txid([1; 32]),
            index: 0,
        }],
        &[(1, foreign(1))],
    );
    assert!(!wallet.touches(&nothing));
    // A spend of the wallet's coin that the wallet never heard of: its removal changes nothing, as in Core's
    // `transactionRemovedFromMempool`, which looks at the transaction and at the wallet's spends of its inputs only.
    assert!(!wallet.touches(&spend(&coinbase, COIN, &foreign(1))));
    // Core records no spend for a coinbase (core:src/wallet/wallet.cpp:843-844): a transaction whose input is the null
    // outpoint, as a coinbase's is, touches nothing, even one that pays the wallet. The wallet's own one does.
    assert!(!wallet.touches(&tx(&[OutPoint::default()], &[(1, script.clone())])));
    assert!(wallet.touches(&coinbase));
    // Being told that they are in the mempool is another matter: a spend of the wallet's coin and a payment concern it.
    let named = |tx: &Transaction| (tx.txid(), tx.clone());
    let theirs = spend(&coinbase, COIN, &foreign(1));
    let paid = tx(
        &[OutPoint {
            txid: Txid([1; 32]),
            index: 0,
        }],
        &[(1, foreign(1)), (1, script.clone())],
    );
    assert_eq!(
        wallet.concerned(&[named(&nothing), named(&theirs), named(&paid)]),
        [theirs.txid(), paid.txid()]
    );
    drop(wallet);

    // A TRUC child of somebody else's that spends an output of an unconfirmed transaction of the wallet: once the wallet
    // noted it as the parent's child, its removal frees the parent again, so it is told of it (Core's `wallet_v3_txs.py`,
    // `v3_conflict_removed_from_mempool`).
    let payment = tx(
        &[OutPoint {
            txid: Txid([2; 32]),
            index: 0,
        }],
        &[(COIN, script), (COIN, foreign(2))],
    );
    let mut child = tx(
        &[OutPoint {
            txid: payment.txid(),
            index: 1,
        }],
        &[(1, foreign(3))],
    );
    child.version = TRUC_VERSION;
    fixture.chain.add_to_mempool(&payment);
    fixture.chain.deliver();
    assert!(!process.wallet().unwrap().touches(&child));
    let mut ordinary = child.clone();
    ordinary.version = 2;
    assert_eq!(
        process
            .wallet()
            .unwrap()
            .concerned(&[(child.txid(), child.clone()), (ordinary.txid(), ordinary)]),
        [child.txid()]
    );
    fixture.chain.add_to_mempool(&child);
    fixture.chain.deliver();
    assert!(process.wallet().unwrap().touches(&child));
}

/// Each of these is asked about by name when the mempool is too large for its list.
#[test]
fn what_is_watched() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let watched = || process.wallet().unwrap().watched();
    assert_eq!(watched(), Watched::default());

    // A coin in a block: its output, and nothing that can be in the mempool.
    let coinbase = coin(&fixture, &process);
    let of = |outputs: &[OutPoint], unconfirmed: &[&Transaction]| Watched {
        outputs: outputs.iter().copied().collect(),
        unconfirmed: unconfirmed.iter().map(|tx| tx.txid()).collect(),
    };
    assert_eq!(watched(), of(&[out(&coinbase, 0)], &[]));

    // A payment to the wallet: what it spends is watched too, because another that spends it contradicts the payment.
    let (_, script) = new_address(&process, "");
    let elsewhere = OutPoint {
        txid: Txid([2; 32]),
        index: 7,
    };
    let payment = tx(
        &[elsewhere],
        &[(1, foreign(1)), (COIN, script.clone()), (1, foreign(2))],
    );
    fixture.chain.add_to_mempool(&payment);
    fixture.chain.deliver();
    let outputs = [out(&coinbase, 0), elsewhere, out(&payment, 1)];
    assert_eq!(watched(), of(&outputs, &[&payment]));

    // One that left the mempool can come back.
    fixture
        .chain
        .remove_from_mempool(&payment.txid(), RemovalReason::Expiry);
    fixture.chain.deliver();
    assert_eq!(watched(), of(&outputs, &[&payment]));

    // Of a TRUC transaction every output.
    let mut truc = tx(
        &[out(&coinbase, 0)],
        &[(1, foreign(1)), (48 * COIN, script)],
    );
    truc.version = TRUC_VERSION;
    fixture.chain.add_to_mempool(&truc);
    fixture.chain.deliver();
    assert_eq!(
        watched(),
        of(
            &[outputs.as_slice(), &[out(&truc, 0), out(&truc, 1)]].concat(),
            &[&payment, &truc]
        )
    );

    // A block has it: the coin that it spends is gone, what it spent is nobody's affair, and its foreign output neither.
    fixture.chain.mine(&foreign(9), std::slice::from_ref(&truc));
    fixture.chain.deliver();
    assert_eq!(
        watched(),
        of(&[elsewhere, out(&payment, 1), out(&truc, 1)], &[&payment])
    );
    assert_eq!(format!("{:?}", watched()), "Watched(<redacted>)");
}

#[test]
fn what_is_sent_again() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let coinbase = coin(&fixture, &process);
    let one = spend(&coinbase, 49 * COIN, &foreign(3));
    fixture.chain.add_to_mempool(&one);
    fixture.chain.deliver();
    fixture
        .chain
        .remove_from_mempool(&one.txid(), RemovalReason::Expiry);
    fixture.chain.deliver();
    process.tick().unwrap();
    assert!(fixture.chain.broadcasts().is_empty());
    // After a day and a half, and a block since it came.
    fixture.host.now.store(NOW + 3 * 86_400, Ordering::Relaxed);
    fixture.mine(1);
    fixture.chain.refuse("no");
    process.tick().unwrap();
    assert!(fixture.chain.broadcasts().is_empty());
    process.tick().unwrap();
    assert!(fixture.chain.broadcasts().is_empty());
    fixture.host.now.store(NOW + 6 * 86_400, Ordering::Relaxed);
    process.tick().unwrap();
    assert_eq!(
        fixture.chain.broadcasts(),
        [(one.txid(), TxBroadcast::MempoolAndBroadcastToAll)]
    );
    assert_eq!(state(&process, &one.txid()), TxState::InMempool);

    // A load gives it to the mempool and to nobody.
    fixture
        .chain
        .remove_from_mempool(&one.txid(), RemovalReason::Expiry);
    fixture.chain.deliver();
    done(&process, "unloadwallet", r#"["w"]"#);
    done(&process, "loadwallet", r#"["w"]"#);
    assert_eq!(
        fixture.chain.broadcasts().last(),
        Some(&(one.txid(), TxBroadcast::MempoolNoBroadcast))
    );
}

/// A load gives the node nothing, because it has no way to take a transaction without telling its peers of it. The timer does
/// later. On regtest the load does what Core's does (`spec/03b` WT-706).
#[test]
fn what_a_load_sends() {
    for (params, sent) in [(&params::SIGNET, 0), (&params::REGTEST, 1)] {
        let fixture = Fixture::on(params);
        let process = fixture.wallet();
        let coinbase = coin(&fixture, &process);
        let one = spend(&coinbase, 49 * COIN, &foreign(3));
        fixture.chain.add_to_mempool(&one);
        fixture.chain.deliver();
        fixture
            .chain
            .remove_from_mempool(&one.txid(), RemovalReason::Expiry);
        fixture.chain.deliver();
        done(&process, "unloadwallet", r#"["w"]"#);
        done(&process, "loadwallet", r#"["w"]"#);
        let given = fixture.chain.broadcasts();
        assert_eq!(given.len(), sent);
        assert!(
            given
                .iter()
                .all(|given| *given == (one.txid(), TxBroadcast::MempoolNoBroadcast))
        );
        if sent == 0 {
            assert_eq!(
                state(&process, &one.txid()),
                TxState::Inactive { abandoned: false }
            );
            fixture.host.now.store(NOW + 3 * 86_400, Ordering::Relaxed);
            fixture.mine(1);
            process.tick().unwrap();
            assert_eq!(
                fixture.chain.broadcasts(),
                [(one.txid(), TxBroadcast::MempoolAndBroadcastToAll)]
            );
        }
    }
}

#[test]
fn wallet_notify() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    config.options.push(WalletOption {
        name: "-walletnotify".to_owned(),
        value: b"set".to_vec(),
    });
    let process = fixture.process_with(config);
    done(&process, "createwallet", r#"["w"]"#);
    let (_, script) = new_address(&process, "");
    let payment = tx(
        &[OutPoint {
            txid: Txid([1; 32]),
            index: 0,
        }],
        &[(COIN, script)],
    );
    fixture.chain.add_to_mempool(&payment);
    fixture.chain.deliver();
    assert_eq!(fixture.host.notified(), [(payment.txid(), None)]);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&payment));
    fixture.chain.deliver();
    let notified = fixture.host.notified();
    assert_eq!(
        notified.last(),
        Some(&(payment.txid(), Some(fixture.chain.tip())))
    );
    drop(process);
}

#[test]
fn blocks_of_the_time_it_was_closed() {
    for filters in [false, true] {
        let fixture = Fixture::new();
        let process = fixture.wallet();
        let (_, script) = new_address(&process, "");
        fixture.mine(1);
        let (old, _) = fixture.chain.tip();
        done(&process, "unloadwallet", r#"["w"]"#);
        // The block it knew is gone, too.
        fixture.chain.disconnect(1, false);
        let coinbase = fixture.chain.mine(&script, &[]);
        fixture.mine(5);
        if filters {
            fixture.chain.with_filters();
        }
        assert!(fixture.chain.tip().0 != old);
        fixture.lines.clear();
        done(&process, "loadwallet", r#"["w"]"#);
        assert_eq!(confirmations(&process, &coinbase.txid()), "6");
        assert_eq!(
            fixture.lines.count("fast variant using block filters"),
            usize::from(filters)
        );
        assert!(
            fixture
                .chain
                .messages()
                .iter()
                .any(|message| message == "Rescanning…")
        );
        process.stop();
    }
}

/// A block that pays an address of the keypool's end makes the keypool longer, and a later one of the same scan is found.
#[test]
fn a_scan_lengthens_the_keypool() {
    for filters in [false, true] {
        let fixture = Fixture::new();
        let process = fixture.wallet();
        let path = fixture.dir.path().join("backup.dat");
        done(
            &process,
            "backupwallet",
            &format!("[{:?}]", path.display().to_string()),
        );
        let scripts: Vec<Script> = (0..25).map(|_| new_address(&process, "").1).collect();
        process.stop();
        let mut made = Vec::new();
        for index in [9, 18, 24] {
            made.push(fixture.chain.mine(&scripts[index], &[]));
            fixture.mine(1);
        }
        if filters {
            fixture.chain.with_filters();
        }
        let folder = fixture.dir.path().join("restored");
        std::fs::create_dir(&folder).unwrap();
        std::fs::copy(&path, folder.join("wallet.dat")).unwrap();
        let mut config = fixture.config();
        config.file.place = rbw_ipc::WalletPlace::Folder(folder);
        let process = fixture.process_with(config);
        done(&process, "loadwallet", r#"["w"]"#);
        assert_eq!(len(&done(&process, "listtransactions", "[]")), 3);
        for tx in &made {
            confirmations(&process, &tx.txid());
        }
        // The next address is after all of them.
        let address = string(&process, "getnewaddress", "[]");
        let info = done(&process, "getaddressinfo", &format!("[{address:?}]"));
        assert_eq!(st(&info, "hdkeypath"), "m/84h/1h/0h/0/25");
        assert_eq!(js(&info, "ischange"), "false");
        // Addresses that were used are in the address book now.
        let labels = done(&process, "getaddressesbylabel", r#"[""]"#);
        assert!(len(&labels) >= 25);
        process.stop();
    }
}

/// A wallet restored from `path`, in a folder of its own.
fn restored(fixture: &Fixture, path: &std::path::Path) -> Process {
    let folder = fixture.dir.path().join("restored");
    std::fs::create_dir(&folder).unwrap();
    std::fs::copy(path, folder.join("wallet.dat")).unwrap();
    let mut config = fixture.config();
    config.file.place = rbw_ipc::WalletPlace::Folder(folder);
    fixture.process_with(config)
}

/// A block that a scan passed by on its filter's word, because it pays an address past the keypool, is not held
/// against the filters when a later block makes the keypool reach that address: the filter was asked about the
/// scripts of its own time, and a scan without filters passes the block by as well (`spec/04` CS-042 rules 1 and 5).
#[test]
fn a_block_passed_before_the_keypool_reached_it() {
    for filters in [false, true] {
        let fixture = Fixture::new();
        let process = fixture.wallet();
        let path = fixture.dir.path().join("backup.dat");
        done(
            &process,
            "backupwallet",
            &format!("[{:?}]", path.display().to_string()),
        );
        let scripts: Vec<Script> = (0..20).map(|_| new_address(&process, "").1).collect();
        process.stop();
        // Index 15 is past the backup's keypool of ten; index 5 then makes the keypool reach 15.
        fixture.chain.mine(&scripts[15], &[]);
        fixture.mine(1);
        let found = fixture.chain.mine(&scripts[5], &[]);
        fixture.mine(1);
        if filters {
            fixture.chain.with_filters();
        }
        let process = restored(&fixture, &path);
        fixture.lines.clear();
        done(&process, "loadwallet", r#"["w"]"#);
        assert_eq!(len(&done(&process, "listtransactions", "[]")), 1);
        confirmations(&process, &found.txid());
        assert_eq!(fixture.lines.count("filters cannot be trusted"), 0);
        assert_eq!(
            fixture.lines.count("fast variant using block filters") > 0,
            filters
        );
        process.stop();
    }
}

/// A node whose filters leave out a script of the wallet's: the spot check fetches the block the filter denied, finds
/// the payment, and the scan fails rather than lose it (`spec/04` CS-042 rule 5).
#[test]
fn filters_that_hide_a_payment() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let path = fixture.dir.path().join("backup.dat");
    done(
        &process,
        "backupwallet",
        &format!("[{:?}]", path.display().to_string()),
    );
    let (_, script) = new_address(&process, "");
    process.stop();
    fixture.chain.mine(&script, &[]);
    fixture.mine(3);
    fixture.chain.with_filters_hiding(&script);
    let process = restored(&fixture, &path);
    fixture.lines.clear();
    let refusal = refused(&process, "loadwallet", r#"["w"]"#);
    assert!(
        refusal.contains("Failed to rescan the wallet during initialization"),
        "{refusal}"
    );
    assert_eq!(
        fixture
            .lines
            .count("denies it holds a transaction of ours, and it does"),
        1
    );
}

/// The same with a scan that saves its progress: the file does not stand past a block that a filter lied about, or that
/// nobody has checked, and the next load does not pass it by (`spec/04` CS-042 rule 5).
#[test]
fn progress_is_not_saved_past_a_lie() {
    // The block that is hidden comes before the one that is seen, and the check before the progress is saved finds it. Or it
    // comes after, and the check at the end does.
    for (hidden_first, saved) in [(true, 0), (false, 1)] {
        let fixture = Fixture::new();
        let process = fixture.wallet();
        let path = fixture.dir.path().join("backup.dat");
        done(
            &process,
            "backupwallet",
            &format!("[{:?}]", path.display().to_string()),
        );
        let (_, hidden) = new_address(&process, "");
        let (_, seen) = new_address(&process, "");
        process.stop();
        let (first, second) = if hidden_first {
            (&hidden, &seen)
        } else {
            (&seen, &hidden)
        };
        fixture.chain.mine(first, &[]);
        fixture.mine(1);
        fixture.chain.mine(second, &[]);
        fixture.mine(3);
        fixture.chain.with_filters_hiding(&hidden);
        // A minute goes by at each look at the clock.
        fixture.host.step.store(60_000, Ordering::Relaxed);
        let mut process = restored(&fixture, &path);
        for _ in 0..2 {
            fixture.lines.clear();
            assert!(
                refused(&process, "loadwallet", r#"["w"]"#)
                    .contains("Failed to rescan the wallet during initialization")
            );
            assert_eq!(fixture.lines.count("(from block 0)"), 1);
            assert_eq!(fixture.lines.count("Saving scan progress"), saved);
            assert_eq!(
                fixture.lines.count("the node's filters cannot be trusted"),
                1
            );
            process.stop();
            drop(process);
            let mut config = fixture.config();
            config.file.place = rbw_ipc::WalletPlace::Folder(fixture.dir.path().join("restored"));
            process = fixture.process_with(config);
        }
        // With honest filters all is found, and the progress is saved.
        fixture.chain.with_filters();
        fixture.lines.clear();
        done(&process, "loadwallet", r#"["w"]"#);
        assert_eq!(fixture.lines.count("Saving scan progress"), 2);
        assert_eq!(len(&done(&process, "listtransactions", "[]")), 2);
        assert_eq!(recorded(&process), Some(fixture.chain.tip().0));
    }
}

/// A transaction of the wallet's that is not confirmed spends an output that is not the wallet's: alone, as a payment
/// to the wallet does, or beside a coin of the wallet's, as a payjoin or a coinjoin does. A block the wallet has not seen
/// spends that output again; it pays the wallet nothing and spends nothing of the wallet's. Its filter holds the script
/// of the output it spends, and so does the question the rescan asks the filters: the block is read and the transaction
/// is conflicted, as a scan without filters finds (`spec/04` CS-042 rule 4).
#[test]
fn an_output_that_is_not_ours_spent_again() {
    for filters in [false, true] {
        for beside_a_coin_of_ours in [false, true] {
            let case = format!("filters {filters}, beside a coin of ours {beside_a_coin_of_ours}");
            let fixture = Fixture::new();
            let process = fixture.wallet();
            let (_, script) = new_address(&process, "");
            let theirs = fixture.chain.mine(&foreign(7), &[]);
            let ours = fixture.chain.mine(&script, &[]);
            fixture.mine(1);
            let mut spent = vec![out(&theirs, 0)];
            if beside_a_coin_of_ours {
                spent.push(out(&ours, 0));
            }
            let pending = tx(&spent, &[(COIN, script.clone()), (49 * COIN, foreign(6))]);
            fixture.chain.add_to_mempool(&pending);
            fixture.chain.deliver();
            assert_eq!(
                state(&process, &pending.txid()),
                TxState::InMempool,
                "{case}"
            );
            done(&process, "unloadwallet", r#"["w"]"#);
            // Somebody else spends the output again, in a block.
            let again = tx(&[out(&theirs, 0)], &[(50 * COIN - 1000, foreign(8))]);
            fixture
                .chain
                .mine(&foreign(1), std::slice::from_ref(&again));
            let (block, _) = fixture.chain.tip();
            fixture.mine(2);
            if filters {
                fixture.chain.with_filters();
            }
            fixture.lines.clear();
            done(&process, "loadwallet", r#"["w"]"#);
            assert_eq!(
                fixture.lines.count("fast variant using block filters"),
                usize::from(filters),
                "{case}"
            );
            assert_eq!(
                fixture.lines.count("filters cannot be trusted"),
                0,
                "{case}"
            );
            assert!(
                matches!(
                    state(&process, &pending.txid()),
                    TxState::BlockConflicted { block: by, .. } if by == block
                ),
                "{case}: {:?}",
                state(&process, &pending.txid())
            );
            assert_eq!(confirmations(&process, &pending.txid()), "-3", "{case}");
            process.stop();
        }
    }
}

/// The wallet is told of blocks from before its birth that nobody read (CS-033): it stands at the last of them, and
/// says once that it skips and once how many. A key that came into it meanwhile and is older puts an end to it.
#[test]
fn blocks_that_nobody_read() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let wallet = process.wallet().unwrap();
    let edge = wallet.birth_time() - 2 * TIMESTAMP_WINDOW;
    assert!(wallet.passes_over(edge - 1));
    assert!(!wallet.passes_over(edge));
    let height = || wallet.lock().state.last_block_height();
    let old = |height: i32, count: u64| OldBlocks {
        last: BlockHash([7; 32]),
        height,
        count,
        chain_time_max: edge - 1,
    };
    fixture.lines.clear();
    assert!(wallet.blocks_passed_over(&old(500, 480)));
    assert!(wallet.blocks_passed_over(&old(520, 20)));
    assert_eq!(height(), 520);
    assert_eq!(wallet.lock().state.last_block_hash(), BlockHash([7; 32]));
    let next = |height: i32, chain_time_max: i64| BlockInfo {
        hash: BlockHash([8; 32]),
        prev_hash: Some(BlockHash([7; 32])),
        height,
        transactions: &[],
        time: chain_time_max,
        chain_time_max,
    };
    // One that was read counts too.
    wallet.block_connected(&next(521, edge - 1)).unwrap();
    assert_eq!(
        fixture
            .lines
            .count("Skipping blocks older than the wallet's birth"),
        1
    );
    assert_eq!(
        fixture.lines.count("at height 500 and every one before it"),
        1
    );
    wallet.block_connected(&next(522, edge)).unwrap();
    assert_eq!(
        fixture
            .lines
            .count("Skipped 501 blocks older than the wallet's birth"),
        1
    );

    wallet.maybe_update_birth_time(wallet.birth_time() - 1);
    assert!(!wallet.blocks_passed_over(&old(600, 78)));
    assert_eq!(height(), 522);
}

#[test]
fn blocks_that_are_pruned() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    fixture.mine(1);
    done(&process, "unloadwallet", r#"["w"]"#);
    for _ in 0..3 {
        fixture.chain.mine(&foreign(1), &[]);
    }
    fixture.chain.deliver();
    fixture.chain.prune(2);
    assert_eq!(
        refused(&process, "loadwallet", r#"["w"]"#),
        "-4: Wallet loading failed. Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of a pruned node)"
    );
}

#[test]
fn a_wallet_of_another_chain() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    process.stop();
    let chain = crate::played::PlayedChain::new(0);
    chain.disconnect(1, false);
    chain.mine(&foreign(1), &[]);
    let other = Fixture { chain, ..fixture };
    let process = other.process();
    assert_eq!(
        refused(&process, "loadwallet", r#"["w"]"#),
        "-4: Wallet loading failed. Wallet files should not be reused across chains. Restart bitcoind with -walletcrosschain to override."
    );
}

/// A call waits for what the chain has to say.
#[test]
fn calls_wait_for_the_chain() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (address, script) = new_address(&process, "");
    fixture.chain.mine(&script, &[]);
    // Nobody has delivered.
    assert_eq!(
        text(
            &process,
            "getreceivedbyaddress",
            &format!("[{address:?},1,true]")
        ),
        "50.00000000"
    );
}

/// An unload waits for the calls that have the wallet, and calls come from many threads.
#[test]
fn calls_at_the_same_time() {
    let fixture = Fixture::new();
    let process = Arc::new(fixture.wallet());
    let mut threads = Vec::new();
    for _ in 0..4 {
        let process = Arc::clone(&process);
        threads.push(std::thread::spawn(move || {
            (0..20)
                .map(|_| string(&process, "getnewaddress", "[]"))
                .collect::<Vec<_>>()
        }));
    }
    let mut addresses: Vec<String> = threads
        .into_iter()
        .flat_map(|thread| thread.join().unwrap())
        .collect();
    addresses.sort();
    addresses.dedup();
    assert_eq!(addresses.len(), 80);

    let in_use = process.wallet().unwrap();
    let unloading = {
        let process = Arc::clone(&process);
        std::thread::spawn(move || text(&process, "unloadwallet", r#"["w"]"#))
    };
    while process.wallet().is_some() {
        std::thread::yield_now();
    }
    assert!(!unloading.is_finished());
    drop(in_use);
    assert_eq!(unloading.join().unwrap(), "{}");
    done(&process, "loadwallet", r#"["w"]"#);
    let labels = done(&process, "getaddressesbylabel", r#"[""]"#);
    assert_eq!(len(&labels), 80);
    let first = script_of(&process, &addresses[0]);
    assert!(process.wallet().unwrap().lock().storage.is_mine(&first));
    assert_eq!(st(at(&labels, &addresses[0]), "purpose"), "receive");
}
