//! `core:src/test/miniminer_tests.cpp`, the cases that ask for bump fees. The transactions are numbers here: a size, a fee and parents.

use std::collections::{BTreeMap, BTreeSet};

use rbw_coinselect::FeeRate;
use rbw_keys::{OutPoint, Txid};

use crate::mini_miner::{Cluster, MAX_TRANSACTIONS, MempoolTx, MiniMiner};

const CENT: i64 = 1_000_000;
const COIN: i64 = 100 * CENT;
const LOW: i64 = CENT / 2000;
const MED: i64 = CENT / 200;
const HIGH: i64 = CENT / 10;

/// A mempool of transactions 0, 1, … and what each spends.
#[derive(Default)]
struct Pool {
    txs: Vec<MempoolTx>,
    spenders: BTreeMap<OutPoint, Txid>,
}

fn id(n: usize) -> Txid {
    Txid([u8::try_from(n).unwrap() + 1; 32])
}

fn out(n: usize, index: u32) -> OutPoint {
    OutPoint { txid: id(n), index }
}

impl Pool {
    /// `make_tx`: the outputs it spends that are in the mempool, and how many outputs it has. Without any it spends one of the chain.
    fn add(&mut self, inputs: &[OutPoint], outputs: usize, fee: i64) -> usize {
        let n = self.txs.len();
        for input in inputs {
            self.spenders.insert(*input, id(n));
        }
        self.txs.push(MempoolTx {
            size: i64::try_from(10 + 41 * inputs.len().max(1) + 11 * outputs).unwrap(),
            modified_fee: fee,
            parents: inputs.iter().map(|input| input.txid).collect(),
        });
        n
    }

    fn miner(&self, outpoints: &[OutPoint]) -> MiniMiner {
        let cluster: Cluster = self
            .txs
            .iter()
            .enumerate()
            .map(|(n, tx)| (id(n), tx.clone()))
            .collect();
        let in_mempool: BTreeSet<Txid> = cluster.keys().copied().collect();
        MiniMiner::new(outpoints, Some(&cluster), &in_mempool, &self.spenders)
    }

    fn bump_fees(&self, outpoints: &[OutPoint], target: FeeRate) -> BTreeMap<OutPoint, i64> {
        let fees = self.miner(outpoints).bump_fees(target);
        assert_eq!(fees.len(), outpoints.len());
        // `sanity_check`: no fee is negative, and all outputs of a transaction have the same.
        let mut of_tx = BTreeMap::new();
        for (outpoint, fee) in &fees {
            assert!(*fee >= 0);
            assert_eq!(of_tx.entry(outpoint.txid).or_insert(*fee), fee);
        }
        fees
    }

    /// The bump fee of transactions as one, from what they pay to a target.
    fn missing(&self, txs: &[usize], target: FeeRate) -> i64 {
        let size: i64 = txs.iter().map(|n| self.txs[*n].size).sum();
        let fee: i64 = txs.iter().map(|n| self.txs[*n].modified_fee).sum();
        (target.fee(i32::try_from(size).unwrap()) - fee).max(0)
    }

    fn rate(&self, txs: &[usize]) -> FeeRate {
        let size: i64 = txs.iter().map(|n| self.txs[*n].size).sum();
        let fee: i64 = txs.iter().map(|n| self.txs[*n].modified_fee).sum();
        FeeRate::from_fee(fee, i32::try_from(size).unwrap())
    }
}

fn targets() -> Vec<FeeRate> {
    [
        0,
        500,
        999,
        1000,
        2000,
        2500,
        3333,
        7800,
        11199,
        23330,
        50000,
        5 * CENT,
    ]
    .into_iter()
    .map(FeeRate::from_sat_per_kvb)
    .collect()
}

#[test]
fn miniminer_1p1c() {
    let mut pool = Pool::default();
    for (parent, child) in [
        (MED, MED),
        (LOW, HIGH),
        // The child's fee is mostly from `PrioritiseTransaction`.
        (LOW, LOW + CENT / 100),
        (HIGH, LOW),
    ] {
        let parent = pool.add(&[], 2, parent);
        pool.add(&[out(parent, 0)], 1, child);
    }
    let unspent: Vec<OutPoint> = (0..4)
        .flat_map(|pair| [out(2 * pair, 1), out(2 * pair + 1, 0)])
        .collect();
    let spent: Vec<OutPoint> = (0..4).map(|pair| out(2 * pair, 0)).collect();
    let of_parents: Vec<OutPoint> = (0..4)
        .flat_map(|pair| [out(2 * pair, 0), out(2 * pair, 1)])
        .collect();

    let nowhere = [out(100, 0), out(101, 3)];
    for target in targets() {
        let fees = pool.bump_fees(&nowhere, target);
        assert!(fees.values().all(|fee| *fee == 0));

        let fees = pool.bump_fees(&unspent, target);
        let expected = |parent: usize| {
            if target <= pool.rate(&[parent, parent + 1]) {
                0
            } else {
                pool.missing(&[parent], target)
            }
        };
        assert_eq!(fees[&out(0, 1)], pool.missing(&[0], target));
        assert_eq!(fees[&out(2, 1)], expected(2));
        assert_eq!(fees[&out(4, 1)], expected(4));

        // Outputs that are spent: what spends them is to be replaced, and lifts nothing.
        for asked in [&spent, &of_parents] {
            let fees = pool.bump_fees(asked, target);
            for parent in [0, 2, 4] {
                assert_eq!(fees[&out(parent, 0)], pool.missing(&[parent], target));
            }
        }
    }
}

#[test]
fn miniminer_overlap() {
    let mut pool = Pool::default();
    pool.add(&[], 2, LOW);
    pool.add(&[], 2, MED);
    pool.add(&[], 2, HIGH);
    pool.add(&[out(0, 0), out(1, 0), out(2, 0)], 3, HIGH);
    pool.add(&[], 2, HIGH);
    pool.add(&[out(4, 0)], 3, LOW);
    pool.add(&[out(5, 0)], 2, MED);
    pool.add(&[out(5, 1)], 2, HIGH);
    let unspent = [
        out(0, 1),
        out(1, 1),
        out(2, 1),
        out(3, 0),
        out(3, 1),
        out(3, 2),
        out(4, 1),
        out(5, 2),
        out(6, 0),
        out(7, 0),
    ];
    let total = |outpoints: &[OutPoint], target| pool.miner(outpoints).total_bump_fees(target);

    // "Extremely high feerate: everybody's bumpfee is from their full ancestor set."
    let target = FeeRate::from_sat_per_kvb(COIN);
    let fees = pool.bump_fees(&unspent, target);
    for (outpoint, ancestors) in [
        (out(0, 1), &[0][..]),
        (out(3, 0), &[0, 1, 2, 3]),
        (out(6, 0), &[4, 5, 6]),
        (out(7, 0), &[4, 5, 7]),
    ] {
        assert!(pool.rate(ancestors) < target);
        assert_eq!(fees[&outpoint], pool.missing(ancestors, target));
    }
    assert_eq!(
        total(&[out(3, 0), out(3, 1)], target),
        Some(pool.missing(&[0, 1, 2, 3], target))
    );
    assert_eq!(
        total(&[out(6, 0), out(7, 0)], target),
        Some(pool.missing(&[4, 5, 6, 7], target))
    );

    // "Feerate just below tx4: tx6 and tx7 have different bump fees."
    let target = FeeRate::from_sat_per_kvb(pool.rate(&[4]).sat_per_kvb() - 5);
    let fees = pool.bump_fees(&unspent, target);
    assert_eq!(fees[&out(6, 0)], pool.missing(&[5, 6], target));
    assert_eq!(fees[&out(7, 0)], pool.missing(&[5, 7], target));
    assert_eq!(
        total(&[out(6, 0), out(7, 0)], target),
        Some(pool.missing(&[5, 6], target))
    );

    // "Feerate between tx6 and tx7's ancestor feerates: don't need to bump tx5 because tx7 already does."
    let target = FeeRate::from_fee(MED + 10, i32::try_from(pool.txs[6].size).unwrap());
    assert!(target <= pool.rate(&[5, 7]));
    let fees = pool.bump_fees(&unspent, target);
    assert_eq!(fees[&out(6, 0)], pool.missing(&[6], target));
    assert_eq!(fees[&out(7, 0)], 0);
}

#[test]
fn a_negative_fee_and_no_cluster() {
    // `miniminer_negative`: a target of zero lifts a negative fee to zero, as nothing is below zero for the template.
    let mut pool = Pool::default();
    pool.add(&[], 1, 1000 - 50_000);
    let fees = pool.bump_fees(&[out(0, 0)], FeeRate::from_sat_per_kvb(0));
    assert_eq!(fees[&out(0, 0)], 49_000);

    // What cannot be calculated: the cluster is too large.
    let in_mempool = BTreeSet::from([id(0)]);
    let nothing = BTreeMap::new();
    let target = FeeRate::from_sat_per_kvb(1000);
    let miner = || MiniMiner::new(&[out(0, 0)], None, &in_mempool, &nothing);
    assert!(miner().bump_fees(target).is_empty());
    assert_eq!(miner().total_bump_fees(target), None);
    assert_eq!(MAX_TRANSACTIONS, 500);
}
