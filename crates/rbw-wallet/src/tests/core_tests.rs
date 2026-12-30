//! `core:src/wallet/test/wallet_tests.cpp`, `wallet_transaction_tests.cpp` and `walletload_tests.cpp`, what does not spend or has a setting
//! of the node's in it. A block file of Core's is a block here.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use rbw_keys::{Destination, Key, OutPoint, Script, Transaction, TxIn, TxOut, Txid, params};
use rbw_walletdb::error::DbErrors;
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::records::{DescriptorId, WalletDescriptor};
use rbw_walletdb::wallet_tx::{BlockHash, TxState};

use super::{
    COIN, Fixture, add_key, combo, done, import, key, mock_wallet, mock_wallet_on, raw_pub_key,
    set_flag, synced_wallet, wallet_on,
};
use crate::chain::{Chain, TxBroadcast};
use crate::played::{PlayedChain, PlayedHost, out, tx};
use crate::transaction::{BlockTime, WalletTx};
use crate::wallet::scan::{
    Access, RescanReserver, ScanResult, ScanStatus, scan_for_wallet_transactions,
};
use crate::wallet::{Options, Wallet};

/// `TestChain100Setup`: a hundred blocks that pay the first key.
pub(super) fn chain_100() -> (Arc<PlayedChain>, Arc<PlayedHost>, Key) {
    let chain = PlayedChain::new(0);
    let coinbase_key = key(1);
    for _ in 0..100 {
        chain.mine(&raw_pub_key(&coinbase_key), &[]);
    }
    chain.deliver();
    (chain, PlayedHost::new(2_000_000), coinbase_key)
}

/// `TestSimpleSpend`, without a signature.
fn simple_spend(from: &Transaction, index: u32, script: &Script) -> Transaction {
    let value = from.outputs[usize::try_from(index).unwrap()].value - COIN / 10;
    tx(&[out(from, index)], &[(value, script.clone())])
}

pub(super) fn scan(wallet: &Wallet, start: BlockHash, height: i32, save: bool) -> ScanResult {
    let mut reserver = RescanReserver::new(wallet.shared());
    assert!(reserver.reserve(false));
    scan_for_wallet_transactions(
        &mut Access::Free(wallet),
        start,
        height,
        None,
        &reserver,
        save,
    )
    .unwrap()
}

fn immature(wallet: &Wallet) -> i64 {
    wallet.lock_and(|st, state| state.balance(st, 0, true, false).immature)
}

fn best_block(wallet: &Wallet) -> BlockHash {
    wallet.lock_and(|st, _| {
        let locator = st.batch().unwrap().read_best_block().unwrap().unwrap();
        *locator.0.first().unwrap()
    })
}

#[test]
fn update_non_range_descriptor() {
    let wallet = mock_wallet(&PlayedChain::new(0), &PlayedHost::new(1));
    set_flag(&wallet, WalletFlags::DESCRIPTORS);
    let text = combo(&key(7));
    import(&wallet, &text, (0, 0, 0));
    import(&wallet, &text, (0, 0, 0));
}

#[test]
fn scan_for_wallet_transactions_() {
    let (chain, host, coinbase_key) = chain_100();
    let (old, old_height) = chain.tip();
    chain.mine(&raw_pub_key(&coinbase_key), &[]);
    let (new, new_height) = chain.tip();

    // An unknown block to start at.
    let wallet = synced_wallet(&chain, &host);
    add_key(&wallet, &coinbase_key);
    let result = scan(&wallet, BlockHash::ZERO, 0, false);
    assert_eq!(result.status, ScanStatus::Failure);
    assert_eq!(
        result.last_failed_block.unwrap_or_default(),
        BlockHash::ZERO
    );
    assert_eq!(result.last_scanned_block, None);
    assert_eq!(result.last_scanned_height, None);
    assert_eq!(immature(&wallet), 0);

    // Both blocks.
    let wallet = synced_wallet(&chain, &host);
    add_key(&wallet, &coinbase_key);
    host.step.store(60_000, Ordering::Relaxed);
    assert_eq!(best_block(&wallet), new);
    let result = scan(&wallet, old, old_height, true);
    assert_eq!(result.status, ScanStatus::Success);
    assert_eq!(result.last_failed_block, None);
    assert_eq!(result.last_scanned_block, Some(new));
    assert_eq!(result.last_scanned_height, Some(new_height));
    assert_eq!(immature(&wallet), 100 * COIN);
    assert_eq!(best_block(&wallet), new);
    host.step.store(0, Ordering::Relaxed);

    // The older one is pruned.
    chain.prune(usize::try_from(old_height).unwrap());
    let wallet = synced_wallet(&chain, &host);
    add_key(&wallet, &coinbase_key);
    let result = scan(&wallet, old, old_height, false);
    assert_eq!(result.status, ScanStatus::Failure);
    assert_eq!(result.last_failed_block, Some(old));
    assert_eq!(result.last_scanned_block, Some(new));
    assert_eq!(result.last_scanned_height, Some(new_height));
    assert_eq!(immature(&wallet), 50 * COIN);

    // So is the other.
    chain.prune(usize::try_from(new_height).unwrap());
    let wallet = synced_wallet(&chain, &host);
    add_key(&wallet, &coinbase_key);
    let result = scan(&wallet, old, old_height, false);
    assert_eq!(result.status, ScanStatus::Failure);
    assert_eq!(result.last_failed_block, Some(new));
    assert_eq!(result.last_scanned_block, None);
    assert_eq!(result.last_scanned_height, None);
    assert_eq!(immature(&wallet), 0);
}

#[test]
fn scan_for_wallet_transactions_abort() {
    let (chain, host, _) = chain_100();
    let wallet = synced_wallet(&chain, &host);
    // Nothing is scanned: it is for no later scan.
    wallet.abort_rescan();
    let mut reserver = RescanReserver::new(wallet.shared());
    assert!(reserver.reserve(false));
    assert!(!wallet.is_aborting_rescan());
    // It is reserved, and has not begun.
    wallet.abort_rescan();
    let result = scan_for_wallet_transactions(
        &mut Access::Free(&wallet),
        chain.hash_at(0),
        0,
        None,
        &reserver,
        false,
    )
    .unwrap();
    assert_eq!(result.status, ScanStatus::UserAbort);
    assert_eq!(result.last_scanned_block, None);
    assert_eq!(result.last_scanned_height, None);
    assert_eq!(result.last_failed_block, None);
}

#[test]
fn compute_time_smart() {
    let chain = PlayedChain::new(0);
    let host = PlayedHost::new(0);
    let wallet = synced_wallet(&chain, &host);
    let add = |lock_time: u32, now: i64, block_time: i64| -> u32 {
        let tx = Transaction {
            lock_time,
            ..Transaction::default()
        };
        host.now.store(now, Ordering::Relaxed);
        let state = if block_time > 0 {
            TxState::Confirmed {
                block: chain.add_block(block_time),
                height: 0,
                position: 0,
            }
        } else {
            TxState::Inactive { abandoned: false }
        };
        wallet.lock_and(|st, wallet| {
            let mut update = |tx: &mut WalletTx, _: bool| {
                tx.state = state;
                true
            };
            let time = (block_time > 0).then_some(BlockTime::New(block_time));
            wallet
                .add_to_wallet(st, &tx, state, Some(&mut update), time)
                .unwrap();
            wallet.wallet_tx(&tx.txid()).unwrap().time_smart
        })
    };
    // The clock is before the block.
    assert_eq!(add(1, 100, 120), 100);
    // It stays.
    assert_eq!(add(1, 200, 220), 100);
    // There is no block.
    assert_eq!(add(2, 300, 0), 300);
    // The block is before the clock.
    assert_eq!(add(3, 420, 400), 400);
    // The last entry is after both.
    assert_eq!(add(4, 500, 390), 400);
    // Entries from the future: the last that is not more than 300 seconds ahead.
    assert_eq!(add(5, 50, 600), 300);
}

#[test]
fn load_receive_requests() {
    let chain = PlayedChain::new(0);
    let host = PlayedHost::new(1);
    let pkh = Destination::PubKeyHash([0; 20]);
    let sh = Destination::ScriptHash([0; 20]);
    let requests = |wallet: &Wallet| -> Vec<Vec<u8>> {
        wallet.lock_and(|_, state| {
            state
                .address_receive_requests()
                .iter()
                .map(|request| request.expose().to_vec())
                .collect()
        })
    };

    let wallet = mock_wallet(&chain, &host);
    set_flag(&wallet, WalletFlags::DESCRIPTORS);
    wallet.lock_and(|st, state| {
        assert!(!state.is_address_previously_spent(&pkh));
        let mut batch = st.batch().unwrap();
        batch
            .write_address_previously_spent(&st.encode(&pkh), true)
            .unwrap();
        batch
            .write_address_previously_spent(&st.encode(&sh), true)
            .unwrap();
        for (destination, id, value) in [
            (&pkh, "0", Some("val_rr00")),
            (&pkh, "0", None),
            (&pkh, "1", Some("val_rr10")),
            (&pkh, "1", Some("val_rr11")),
            (&sh, "2", Some("val_rr20")),
        ] {
            assert!(match value {
                Some(value) => state.set_address_receive_request(
                    st,
                    &mut batch,
                    destination,
                    id,
                    value.as_bytes()
                ),
                None => state.erase_address_receive_request(st, &mut batch, destination, id),
            });
        }
    });

    let reload = |wallet: Arc<Wallet>| {
        let store = Arc::into_inner(wallet)
            .unwrap()
            .into_locked()
            .storage
            .into_store();
        let wallet = wallet_on(&chain, &host, &params::REGTEST, store);
        wallet.lock_and(|st, state| {
            assert_eq!(state.populate_from_db(st).unwrap(), DbErrors::LoadOk);
        });
        wallet
    };
    let wallet = reload(wallet);
    wallet.lock_and(|st, state| {
        assert!(state.is_address_previously_spent(&pkh));
        assert!(state.is_address_previously_spent(&sh));
        assert!(
            st.run_within_txn(|batch| {
                batch
                    .write_address_previously_spent(&st.encode(&pkh), false)
                    .unwrap();
                batch.erase_address_data(&st.encode(&sh)).unwrap();
                Ok(true)
            })
            .unwrap()
        );
    });
    assert_eq!(
        requests(&wallet),
        [b"val_rr11".to_vec(), b"val_rr20".to_vec()]
    );

    let wallet = reload(wallet);
    wallet.lock_and(|_, state| {
        assert!(!state.is_address_previously_spent(&pkh));
        assert!(!state.is_address_previously_spent(&sh));
    });
    assert_eq!(requests(&wallet), [b"val_rr11".to_vec()]);
}

#[test]
fn wallet_disableprivkeys() {
    let (chain, host, _) = chain_100();
    let wallet = mock_wallet(&chain, &host);
    set_flag(&wallet, WalletFlags::DESCRIPTORS);
    set_flag(&wallet, WalletFlags::DISABLE_PRIVATE_KEYS);
    wallet.lock_and(|st, state| {
        assert!(
            state
                .new_destination(st, rbw_descriptor::OutputType::Bech32, b"")
                .unwrap()
                .is_err()
        );
    });
}

/// `CreateWallet`: the transactions of the time before a wallet is loaded, and of the time while it is, are found.
#[test]
fn create_wallet() {
    let fixture = Fixture::new();
    let (chain, lines) = (&fixture.chain, &fixture.lines);
    let coinbase_key = key(1);
    let mut coinbases = Vec::new();
    for _ in 0..100 {
        chain.mine(&raw_pub_key(&coinbase_key), &[]);
    }
    chain.deliver();
    let process = fixture.wallet();
    let key = key(9);
    add_key(&process.wallet().unwrap(), &key);
    done(&process, "unloadwallet", r#"["w"]"#);

    lines.clear();
    let mine = |txs: &[Transaction]| chain.mine(&raw_pub_key(&coinbase_key), txs);
    let broadcast = |tx: &Transaction| {
        chain
            .broadcast_transaction(tx, COIN / 10, TxBroadcast::MempoolNoBroadcast)
            .unwrap()
            .unwrap();
    };
    coinbases.push(mine(&[]));
    let block_tx = simple_spend(&coinbases[0], 0, &raw_pub_key(&key));
    coinbases.push(mine(std::slice::from_ref(&block_tx)));
    let mempool_tx = simple_spend(&coinbases[1], 0, &raw_pub_key(&key));
    broadcast(&mempool_tx);

    // The calls about them wait.
    done(&process, "loadwallet", r#"["w"]"#);
    assert_eq!(lines.count("[w] Rescan completed"), 1);
    // The block's transaction, and the mempool's twice.
    assert_eq!(lines.count("[w] AddToWallet"), 3);
    let has = |wallet: &Wallet, tx: &Transaction| wallet.lock().state.txs.contains_key(&tx.txid());
    {
        let wallet = process.wallet().unwrap();
        assert!(has(&wallet, &block_tx));
        assert!(has(&wallet, &mempool_tx));
    }
    // They come, of both again.
    chain.deliver();
    assert_eq!(lines.count("[w] AddToWallet"), 5);
    done(&process, "unloadwallet", r#"["w"]"#);
    process.stop();

    // While it is loaded.
    lines.clear();
    let process = fixture.process();
    let config = fixture.config();
    let wallet = Wallet::load_at_start(
        process.environment(),
        &Options(&config.options),
        &config.file,
        &mut Vec::new(),
    )
    .unwrap();
    coinbases.push(mine(&[]));
    let block_tx = simple_spend(&coinbases[2], 0, &raw_pub_key(&key));
    coinbases.push(mine(std::slice::from_ref(&block_tx)));
    let mempool_tx = simple_spend(&coinbases[3], 0, &raw_pub_key(&key));
    broadcast(&mempool_tx);
    chain.deliver();
    let wallet = wallet.start().unwrap();
    // The notifications of both, and the two transactions of the mempool.
    assert_eq!(lines.count("[w] AddToWallet"), 4);
    assert!(has(&wallet, &block_tx));
    assert!(has(&wallet, &mempool_tx));
    wallet.detach();
    wallet.release().unwrap().unwrap();
}

#[test]
fn remove_txs() {
    let fixture = Fixture::new();
    let chain = &fixture.chain;
    let coinbase_key = key(1);
    let process = fixture.wallet();
    let wallet = process.wallet().unwrap();
    add_key(&wallet, &key(9));

    let prev_tx = chain.mine(&raw_pub_key(&coinbase_key), &[]);
    let block_tx = simple_spend(&prev_tx, 0, &raw_pub_key(&key(9)));
    chain.mine(&raw_pub_key(&coinbase_key), std::slice::from_ref(&block_tx));
    chain.deliver();

    wallet.lock_and(|st, state| {
        let (txid, prev) = (block_tx.txid(), prev_tx.txid());
        assert!(state.has_wallet_spend(&prev_tx, &prev));
        assert!(state.txs.contains_key(&txid));
        state.remove_txs(st, &[txid]).unwrap().unwrap();
        assert!(!state.has_wallet_spend(&prev_tx, &prev));
        assert!(!state.txs.contains_key(&txid));
    });
}

#[test]
fn wallet_load_descriptors() {
    let chain = PlayedChain::new(0);
    let host = PlayedHost::new(1);
    let load = |id: DescriptorId, text: &str, active: bool| {
        let wallet = mock_wallet_on(&chain, &host, &params::MAIN);
        wallet.lock_and(|st, state| {
            let mut batch = st.batch().unwrap();
            // Core's test writes no flags; a file without them is refused here (spec/05 WF-121), so it is a descriptor
            // wallet's.
            batch
                .write_wallet_flags(WalletFlags::new(WalletFlags::DESCRIPTORS).unwrap())
                .unwrap();
            let value = WalletDescriptor {
                descriptor: rbw_keys::SecretBytes::new(text.as_bytes().to_vec()),
                creation_time: 0,
                next_index: 0,
                range_start: 0,
                range_end: 0,
            };
            batch.write_descriptor(id, &value).unwrap();
            if active {
                // `OutputType::UNKNOWN`
                let mut key = vec![17];
                key.extend_from_slice(b"activeexternalspk");
                key.push(4);
                batch.raw().write(&key, &[0; 32], true).unwrap();
            }
            drop(batch);
            state.populate_from_db(st).unwrap()
        })
    };
    // An active descriptor that is not known.
    assert_eq!(
        load(
            DescriptorId([0; 32]),
            "trx(tpubD6NzVbkrYhZ4Y4S7m6Y5s9GD8FqEMBy56AGphZXuagajudVZEnYyBahZMgHNCTJc2at82YX6s8JiL1Lohu5A3v1Ur76qguNH4QVQ7qYrBQx/86'/1'/0'/0/*)#8pn8tzdt",
            true
        ),
        DbErrors::UnknownDescriptor
    );
    // One with another id.
    let mut one = [0; 32];
    one[0] = 1;
    assert_eq!(
        load(
            DescriptorId(one),
            "wpkh([d34db33f/84h/0h/0h]xpub6DJ2dNUysrn5Vt36jH2KLBT2i1auw1tTSSomg8PhqNiUtx8QX2SvC9nrHu81fT41fvDUnhMjEzQgXnQjKEu3oaqMSzhSrHMxyyoEAmUHQbY/0/*)#cjjspncu",
            false
        ),
        DbErrors::LoadOk
    );
}

/// `wallet_transaction_tests.cpp`, `roundtrip`.
#[test]
fn tx_state_roundtrip() {
    for hash in 0..5 {
        let mut bytes = [0; 32];
        bytes[0] = hash;
        for index in -2..3 {
            let state = TxState::from_stored(BlockHash(bytes), index);
            assert_eq!(state.stored(), (BlockHash(bytes), index));
        }
    }
}

/// `deserialize_rejects_mismatched_variant_txid`, whose text is the load's.
#[test]
fn a_variant_has_the_txid() {
    let spend = OutPoint {
        txid: Txid(*b"\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
        index: 0,
    };
    let output = |value| TxOut {
        value,
        script_pub_key: Script::new().op(0x51),
    };
    let a = Transaction {
        inputs: vec![TxIn {
            prevout: spend,
            ..TxIn::default()
        }],
        outputs: vec![output(COIN)],
        ..Transaction::default()
    };
    let b = Transaction {
        outputs: vec![output(2 * COIN)],
        ..Transaction::default()
    };
    assert_ne!(a.txid(), b.txid());
    let mut tx = WalletTx::new(a, TxState::Inactive { abandoned: false });
    assert!(tx.add_variant(b).is_err());
}
