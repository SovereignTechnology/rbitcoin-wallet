use super::*;
use crate::played::{PlayedNode, elsewhere, out, spend};
use rbw_ipc::WalletOption;
use rbw_keys::TxIn;
use std::collections::HashSet;
use std::sync::Mutex;

#[derive(Default)]
struct Own {
    said: Mutex<Vec<String>>,
}

impl Process for Own {
    fn init_message(&self, message: &str) {
        self.said.lock().unwrap().push(message.to_owned());
    }

    fn fatal(&self, text: &str) {
        self.said.lock().unwrap().push(format!("fatal: {text}"));
    }
}

struct Stage {
    played: Arc<PlayedNode>,
    node: Node<PlayedNode>,
    own: Arc<Own>,
}

impl Stage {
    fn new(blocks: usize) -> Self {
        let played = PlayedNode::new(blocks);
        let follower = Arc::new(Follower::new(Arc::clone(&played), None));
        let own = Arc::new(Own::default());
        let process: Arc<dyn Process> = Arc::<Own>::clone(&own);
        Self {
            node: Node::new(Arc::clone(&played), follower, process),
            played,
            own,
        }
    }

    fn at(&self, height: usize) -> BlockHash {
        convert::block_hash(&self.played.at(height))
    }
}

/// A hash of no block.
const NOWHERE: BlockHash = BlockHash([9; 32]);

#[test]
fn blocks_by_height_and_hash() {
    let stage = Stage::new(5);
    let node = &stage.node;
    assert_eq!(node.height(), Ok(Some(5)));
    assert_eq!(node.block_hash(3), Ok(Some(stage.at(3))));
    assert_eq!(node.block_hash(6), Ok(None));
    assert_eq!(node.block_hash(-1), Ok(None));
    let found = node.find_block(&stage.at(3)).unwrap().unwrap();
    assert_eq!(found.hash, stage.at(3));
    assert_eq!(found.height, 3);
    assert_eq!(found.time, found.max_time);
    assert_eq!(found.mtp_time, found.time - 3000);
    assert!(found.in_active_chain);
    assert_eq!(found.next, Some(stage.at(4)));
    let tip = node.find_block(&stage.at(5)).unwrap().unwrap();
    assert_eq!(tip.next, None);
    assert_eq!(node.find_block(&NOWHERE), Ok(None));
    assert_eq!(node.block(&NOWHERE), Ok(None));
    assert_eq!(node.block(&stage.at(3)).unwrap().unwrap().len(), 1);
    assert_eq!(
        node.find_first_block_with_time_and_height(found.time, 0)
            .unwrap()
            .map(|block| block.height),
        Some(3)
    );
    assert_eq!(
        node.find_first_block_with_time_and_height(0, 4)
            .unwrap()
            .map(|block| block.height),
        Some(4)
    );
    assert_eq!(
        node.find_first_block_with_time_and_height(i64::MAX, 0),
        Ok(None)
    );
}

#[test]
fn ancestors_on_the_chain_and_off_it() {
    let stage = Stage::new(8);
    let node = &stage.node;
    let off: Vec<BlockHash> = (4..=8).map(|height| stage.at(height)).collect();
    stage.played.reorganize(4, &[&[], &[], &[], &[], &[], &[]]);
    let height = |found: Option<FoundBlock>| found.map(|block| block.height);
    for (block, ancestor) in [
        (stage.at(9), stage.at(2)),
        (stage.at(9), stage.at(5)),
        (stage.at(9), stage.at(9)),
        (off[4], stage.at(2)),
        (off[4], off[0]),
        (off[4], off[4]),
    ] {
        let of = node.find_block(&ancestor).unwrap().unwrap().height;
        assert_eq!(
            node.find_ancestor_by_height(&block, of)
                .unwrap()
                .map(|found| found.hash),
            Some(ancestor)
        );
        assert_eq!(
            height(node.find_ancestor_by_hash(&block, &ancestor).unwrap()),
            Some(of)
        );
    }
    assert_eq!(node.find_ancestor_by_hash(&stage.at(9), &off[0]), Ok(None));
    assert_eq!(node.find_ancestor_by_hash(&off[4], &stage.at(5)), Ok(None));
    assert_eq!(node.find_ancestor_by_height(&stage.at(5), 6), Ok(None));
    assert_eq!(node.find_ancestor_by_height(&stage.at(5), -1), Ok(None));
    assert_eq!(node.find_ancestor_by_height(&NOWHERE, 1), Ok(None));
    let stale = node.find_block(&off[4]).unwrap().unwrap();
    assert!(!stale.in_active_chain);
    assert_eq!(stale.next, None);
}

#[test]
fn common_ancestors() {
    let stage = Stage::new(8);
    let node = &stage.node;
    let off = stage.at(8);
    stage.played.reorganize(4, &[&[], &[]]);
    let common = |a: &BlockHash, b: &BlockHash| {
        node.find_common_ancestor(a, b)
            .unwrap()
            .ancestor
            .map(|found| found.height)
    };
    assert_eq!(common(&off, &stage.at(5)), Some(3));
    assert_eq!(common(&stage.at(5), &off), Some(3));
    assert_eq!(common(&off, &stage.at(2)), Some(2));
    assert_eq!(common(&stage.at(5), &stage.at(1)), Some(1));
    assert_eq!(common(&stage.at(1), &stage.at(5)), Some(1));
    assert_eq!(common(&stage.at(4), &stage.at(4)), Some(4));
    let half = node.find_common_ancestor(&stage.at(5), &NOWHERE).unwrap();
    assert_eq!(half.ancestor, None);
    assert_eq!(half.block1.map(|found| found.height), Some(5));
    assert_eq!(half.block2, None);
}

#[test]
fn locators() {
    let stage = Stage::new(40);
    let node = &stage.node;
    let tip = node.locator(&stage.at(40)).unwrap().unwrap();
    let expected: Vec<BlockHash> = Locator::heights(40)
        .into_iter()
        .map(|height| stage.at(height as usize))
        .collect();
    assert_eq!(tip.0, expected);
    assert_eq!(node.find_locator_fork(&tip), Ok(Some(40)));
    let off: Vec<BlockHash> = (0..=40).map(|height| stage.at(height)).collect();
    stage.played.reorganize(25, &[&[]]);
    // Of the old chain, and the fork is the first of them that is on the new one.
    let old = node.locator(&off[40]).unwrap().unwrap();
    assert_eq!(old, tip);
    let fork = expected
        .iter()
        .filter_map(|hash| off.iter().position(|other| other == hash))
        .find(|height| *height < 25)
        .unwrap();
    assert_eq!(
        node.find_locator_fork(&old),
        Ok(Some(i32::try_from(fork).unwrap()))
    );
    assert_eq!(node.locator(&NOWHERE), Ok(None));
    assert_eq!(node.find_locator_fork(&Locator(vec![NOWHERE])), Ok(Some(0)));
    assert_eq!(node.find_locator_fork(&Locator(Vec::new())), Ok(Some(0)));
    assert_eq!(
        node.locator(&stage.at(0)).unwrap().unwrap().0,
        [stage.at(0)]
    );
}

#[test]
fn coins_of_the_chain_and_of_the_mempool() {
    let stage = Stage::new(2);
    let confirmed = spend(&[elsewhere(1)], 3, 1);
    stage.played.mine(std::slice::from_ref(&confirmed));
    stage.played.mine(&[]);
    let parent = spend(&[out(&confirmed, 0)], 2, 2);
    let child = spend(&[out(&parent, 0)], 1, 3);
    stage.played.submit(&parent);
    stage.played.submit(&child);
    let coins = stage
        .node
        .find_coins(&[
            // Spent in the mempool, which Core does not look at.
            out(&confirmed, 0),
            out(&confirmed, 1),
            out(&parent, 0),
            out(&parent, 1),
            out(&parent, 2),
            out(&confirmed, 3),
            elsewhere(7),
        ])
        .unwrap();
    let heights: Vec<Option<u32>> = coins
        .iter()
        .map(|coin| coin.as_ref().map(|coin| coin.height))
        .collect();
    assert_eq!(
        heights,
        [
            Some(3),
            Some(3),
            Some(MEMPOOL_HEIGHT),
            Some(MEMPOOL_HEIGHT),
            None,
            None,
            None
        ]
    );
    assert!(coins.iter().flatten().all(|coin| !coin.coinbase));
    assert!(coins.iter().flatten().all(|coin| coin.out.value == 1000));
    let block = stage.node.block(&stage.at(4)).unwrap().unwrap();
    let coinbase = stage.node.find_coins(&[out(&block[0], 0)]).unwrap();
    assert!(coinbase[0].as_ref().unwrap().coinbase);
}

#[test]
fn what_is_in_the_mempool() {
    let stage = Stage::new(1);
    let node = &stage.node;
    let parent = spend(&[elsewhere(1)], 1, 1);
    let child = spend(&[out(&parent, 0)], 1, 2);
    for tx in [&parent, &child] {
        stage.played.submit(tx);
    }
    assert_eq!(node.is_in_mempool(&parent.txid()), Ok(true));
    assert_eq!(node.is_in_mempool(&Txid([3; 32])), Ok(false));
    assert_eq!(node.has_descendants_in_mempool(&parent.txid()), Ok(true));
    assert_eq!(node.has_descendants_in_mempool(&child.txid()), Ok(false));
    assert_eq!(node.has_descendants_in_mempool(&Txid([3; 32])), Ok(false));
    assert_eq!(
        node.transaction_ancestry(&child.txid()),
        Ok(Ancestry {
            ancestors: 2,
            cluster_count: 2,
            ancestor_size: 200,
            ancestor_fees: 20,
        })
    );
    assert_eq!(
        node.transaction_ancestry(&Txid([3; 32])),
        Ok(Ancestry::default())
    );
    assert_eq!(node.relay_min_fee(), Ok(100));
    // Final, unknown, and what signals.
    assert_eq!(node.is_rbf_opt_in(&child), Ok(RbfState::Final));
    let nowhere = spend(&[elsewhere(5)], 1, 9);
    assert_eq!(node.is_rbf_opt_in(&nowhere), Ok(RbfState::Unknown));
    let mut signals = nowhere;
    signals.inputs.push(TxIn {
        prevout: elsewhere(6),
        sequence: MAX_SEQUENCE_NONFINAL - 1,
        ..TxIn::default()
    });
    assert_eq!(
        node.is_rbf_opt_in(&signals),
        Ok(RbfState::ReplaceableBip125)
    );
}

#[test]
fn what_a_spender_asks() {
    let stage = Stage::new(1);
    let node = &stage.node;
    let rate = FeeRate::from_sat_per_kvb;
    // Each has 100 virtual bytes and pays 10.
    let parent = spend(&[elsewhere(1)], 1, 1);
    let child = spend(&[out(&parent, 0)], 1, 2);
    stage.played.submit(&parent);
    stage.played.submit(&child);
    let (of_parent, of_child) = (out(&parent, 0), out(&child, 0));
    let fees = |outpoints: &[OutPoint], target| node.individual_bump_fees(outpoints, target);
    assert_eq!(fees(&[], rate(1000)), Ok(BTreeMap::new()));
    // What spends it already would be replaced.
    assert_eq!(
        fees(&[of_parent, elsewhere(9)], rate(1000)),
        Ok(BTreeMap::from([(of_parent, 90), (elsewhere(9), 0)]))
    );
    assert_eq!(
        fees(&[of_child], rate(1000)),
        Ok(BTreeMap::from([(of_child, 180)]))
    );
    assert_eq!(
        fees(&[of_child], rate(100)),
        Ok(BTreeMap::from([(of_child, 0)]))
    );
    assert_eq!(
        node.combined_bump_fee(&[of_child, elsewhere(9)], rate(1000)),
        Ok(Some(180))
    );

    let limits = |count, size| {
        stage.played.lock().policy = Some(link::Policy {
            mempool_min_fee: 100,
            min_relay_fee: 100,
            incremental_relay_fee: 50,
            cluster_count: count,
            cluster_size: size,
        });
        let tx = spend(&[of_child, elsewhere(9)], 1, 3);
        node.check_chain_limits(&tx).unwrap()
    };
    let own = u64::try_from(virtual_size_of(&spend(&[of_child, elsewhere(9)], 1, 3))).unwrap();
    let too_many = Err("too many unconfirmed transactions in cluster".to_owned());
    assert_eq!(limits(3, 200 + own), Ok(()));
    assert_eq!(limits(2, 200 + own), too_many);
    assert_eq!(limits(1, 200 + own), too_many);
    assert_eq!(limits(3, 199 + own), too_many);

    assert_eq!(node.relay_incremental_fee(), Ok(50));
    // The relay fee is no floor of the mempool's own.
    assert_eq!(node.mempool_min_fee(), Ok(0));
    stage.played.lock().policy = None;
    assert_eq!(node.mempool_min_fee(), Ok(200));

    assert_eq!(node.maximum_fee_estimation_target_blocks(), Ok(1008));
    assert_eq!(node.fee_rate_estimate(6, false), Ok(None));
    stage.played.lock().estimate = Some(700);
    for (target, conservative, fee_rate) in [
        (0, false, None),
        (1, false, Some(700)),
        (1008, true, Some(1400)),
        (1009, true, None),
    ] {
        assert_eq!(
            node.fee_rate_estimate(target, conservative),
            Ok(fee_rate.map(|fee_rate| FeeRateEstimation {
                fee_rate,
                returned_target: i32::try_from(target).unwrap(),
            }))
        );
    }
}

#[test]
fn the_nodes_options_come_with_the_process() {
    let of = |given: &[(&str, &str)]| {
        let given: Vec<WalletOption> = given
            .iter()
            .map(|(name, value)| WalletOption {
                name: (*name).to_owned(),
                value: value.as_bytes().to_vec(),
            })
            .collect();
        NodeOptions::of(&Options(&given))
    };
    let (fee, limits) = (
        3000,
        PackageLimits {
            ancestors: 25,
            descendants: 25,
        },
    );
    let expected = |dust_relay_fee, limits| NodeOptions {
        dust_relay_fee,
        limits,
    };
    assert_eq!(of(&[]), expected(fee, limits));
    assert_eq!(of(&[]), NodeOptions::default());
    assert_eq!(of(&[("-dustrelayfee", "0")]), expected(0, limits));
    assert_eq!(of(&[("-dustrelayfee", "0.0001")]), expected(10_000, limits));
    let limits = PackageLimits {
        ancestors: 30,
        descendants: 2,
    };
    assert_eq!(
        of(&[
            ("-limitancestorcount", "30"),
            ("-limitdescendantcount", "2")
        ]),
        expected(fee, limits)
    );

    let stage = Stage::new(1);
    let node = stage.node.with_options(expected(7, limits));
    assert_eq!(node.relay_dust_fee(), Ok(7));
    assert_eq!(node.package_limits(), Ok(limits));
}

#[test]
fn a_transaction_is_sent_under_the_wallets_own_limit() {
    let stage = Stage::new(1);
    let node = &stage.node;
    let confirmed = spend(&[elsewhere(1)], 1, 1);
    stage.played.mine(std::slice::from_ref(&confirmed));
    let send = |tx: &Transaction, max: i64| {
        node.broadcast_transaction(tx, max, TxBroadcast::MempoolAndBroadcastToAll)
            .unwrap()
    };
    // Pays all of 1000.
    let all = spend(&[out(&confirmed, 0)], 0, 2);
    assert_eq!(send(&all, 999), Err(MAX_FEE_EXCEEDED.to_owned()));
    assert!(stage.played.lock().sent.is_empty());
    assert_eq!(send(&all, 1000), Ok(()));
    // Its fee is known, so that the node needs no limit.
    let txid = convert::txid_to_link(&all.txid());
    assert_eq!(stage.played.lock().sent, [(txid, true)]);
    // It is not known: the node's own limit.
    let unknown = spend(&[elsewhere(8)], 1, 3);
    assert_eq!(send(&unknown, 1), Ok(()));
    assert_eq!(
        stage.played.lock().sent[1],
        (convert::txid_to_link(&unknown.txid()), false)
    );
    stage.played.lock().refuse = Some((-26, "bad-txns".to_owned()));
    assert_eq!(send(&unknown, 0), Err("bad-txns".to_owned()));
    stage.played.lock().refuse = Some((-27, "whatever".to_owned()));
    assert_eq!(send(&unknown, 0), Err(ALREADY_IN_UTXO_SET.to_owned()));
    stage.played.lock().away = true;
    assert!(
        node.broadcast_transaction(&unknown, 0, TxBroadcast::MempoolAndBroadcastToAll)
            .is_err()
    );
}

#[test]
fn a_mempool_is_delivered_parents_first() {
    let stage = Stage::new(1);
    let parent = spend(&[elsewhere(1)], 1, 1);
    let child = spend(&[out(&parent, 0)], 1, 2);
    stage.played.submit(&child);
    stage.played.submit(&parent);
    let mut seen = Vec::new();
    stage
        .node
        .request_mempool_transactions(&mut |tx| {
            seen.push(tx.clone());
            true
        })
        .unwrap();
    assert_eq!(seen, [parent, child]);
    stage.played.show_mempool(false);
    stage
        .node
        .request_mempool_transactions(&mut |_| panic!("there is none"))
        .unwrap();
}

#[test]
fn a_pruned_node_and_one_that_is_not_ready() {
    let stage = Stage::new(6);
    let node = &stage.node;
    assert_eq!(node.have_pruned(), Ok(false));
    assert_eq!(node.prune_height(), Ok(None));
    assert_eq!(node.have_block_on_disk(0), Ok(true));
    assert_eq!(node.is_ready_to_broadcast(), Ok(true));
    // The first block that is left. Core's prune height is the last one that is gone.
    stage.played.lock().pruned = Some(4);
    assert_eq!(node.have_pruned(), Ok(true));
    assert_eq!(node.prune_height(), Ok(Some(3)));
    assert_eq!(node.have_block_on_disk(3), Ok(false));
    assert_eq!(node.have_block_on_disk(4), Ok(true));
    assert_eq!(node.has_blocks(&stage.at(6), 3, None), Ok(false));
    assert_eq!(node.has_blocks(&stage.at(6), 4, None), Ok(true));
    assert_eq!(node.block(&stage.at(3)), Ok(None));
    stage.played.lock().initial_download = true;
    assert_eq!(node.is_ready_to_broadcast(), Ok(false));
    assert_eq!(node.is_initial_block_download(), Ok(true));
    stage.played.lock().away = true;
    assert_eq!(node.is_ready_to_broadcast(), Ok(false));
    assert_eq!(
        node.height(),
        Err(ChainError::Away("the node is not serving".to_owned()))
    );
    assert!(node.is_in_mempool(&Txid([1; 32])).is_err());
}

#[test]
fn progress_and_the_end() {
    let stage = Stage::new(4);
    let node = &stage.node;
    assert_eq!(node.guess_verification_progress(&stage.at(4)), Ok(1.0));
    assert_eq!(node.guess_verification_progress(&stage.at(2)), Ok(0.5));
    assert_eq!(node.guess_verification_progress(&stage.at(0)), Ok(0.0));
    assert!(!node.shutdown_requested());
    node.interrupt();
    assert!(node.shutdown_requested());
    node.init_message("Rescanning…");
    let error = FollowError::Wallet(rbw_wallet::WalletError::Fatal("the test"));
    assert_eq!(
        node.failed(&error),
        ChainError::Away("Internal error: the test".to_owned())
    );
    assert!(matches!(
        node.failed(&FollowError::Moving),
        ChainError::Away(_)
    ));
    // Asking again does not help.
    for lasting in [FollowError::Unsettled, FollowError::Overtaken(5)] {
        assert_eq!(node.failed(&lasting), ChainError::Lost(lasting.to_string()));
    }
    assert_eq!(
        *stage.own.said.lock().unwrap(),
        ["Rescanning…", "fatal: the test"]
    );
}

/// Filters come many at a time, and a block that has none is said to have none.
#[test]
fn filters_of_blocks() {
    let script = |n: u8| vec![0x51, n];
    let pays = |n: u8| Transaction {
        inputs: vec![TxIn {
            prevout: elsewhere(n),
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 1000,
            script_pub_key: script(n).into(),
        }],
        ..Transaction::default()
    };
    let stage = Stage::new(2);
    let node = &stage.node;
    assert_eq!(node.has_block_filter_index(), Ok(false));
    for n in 0..60 {
        stage.played.mine(&[pays(n)]);
    }
    let matches = |height: usize, scripts: &[Vec<u8>]| {
        node.block_filter_matches_any(&stage.at(height), &scripts.iter().cloned().collect())
    };
    assert_eq!(matches(5, &[script(2)]), Ok(None));

    stage.played.lock().unfiltered = Some(HashSet::from([convert::to_link(&stage.at(20))]));
    assert_eq!(node.has_block_filter_index(), Ok(true));
    let asked = stage.played.asked("filters");
    // The block at height `n + 3` pays script `n`.
    for n in 0..60_u8 {
        let height = usize::from(n) + 3;
        let expected = (height != 20).then_some(n % 2 == 0);
        // Those of the block after it and of none.
        let other = [script(n + 1), script(200)];
        let wanted = [script(n), script(n + 1)];
        let scripts = if n % 2 == 0 { &wanted } else { &other };
        assert_eq!(matches(height, scripts), Ok(expected), "{height}");
    }
    assert_eq!(stage.played.asked("filters") - asked, 2);
    // Off the active chain there is its own.
    let off = stage.at(62);
    stage.played.reorganize(60, &[&[], &[], &[]]);
    let scripts = BTreeSet::from([script(59)]);
    assert_eq!(
        node.block_filter_matches_any(&off, &scripts),
        Ok(Some(true))
    );
    assert_eq!(node.block_filter_matches_any(&NOWHERE, &scripts), Ok(None));
    stage.played.lock().away = true;
    assert!(node.has_block_filter_index().is_err());
    assert!(matches(61, &[script(1)]).is_err());
}
