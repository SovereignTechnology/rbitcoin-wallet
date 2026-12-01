//! What it costs to get unconfirmed outputs to a fee rate: `MiniMiner` (`core:src/node/mini_miner.h`,
//! `core:src/node/mini_miner.cpp`), which Core's wallet asks through its chain (`core:src/node/interfaces.cpp:705-723`).
//!
//! A node has no call for it, so who answers [`crate::chain::Chain`] makes one of these from what the mempool holds
//! (`spec/04a` CC-113). Sums of ancestors are made here from the entries, as `CalculateAncestorData` does: what a node says
//! about them can be of another moment.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rbw_coinselect::{FeeFrac, FeeRate};
use rbw_keys::{OutPoint, Txid};

use crate::policy::int;

/// The most transactions of all clusters together (`GatherClusters`, `core:src/txmempool.cpp:1036-1038`).
pub const MAX_TRANSACTIONS: usize = 500;

/// A transaction of the mempool, with what is asked about it. `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct MempoolTx {
    /// Its size in virtual bytes, adjusted for signature operations.
    pub size: i64,
    /// Its fee, with its delta.
    pub modified_fee: i64,
    /// Its parents in the mempool.
    pub parents: BTreeSet<Txid>,
}

impl fmt::Debug for MempoolTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MempoolTx(<redacted>)")
    }
}

/// The transactions of some clusters.
pub type Cluster = BTreeMap<Txid, MempoolTx>;

/// `MiniMinerMempoolEntry` (`core:src/node/mini_miner.h`).
struct Entry {
    size: i64,
    fee: i64,
    size_with_ancestors: i64,
    fee_with_ancestors: i64,
    parents: BTreeSet<Txid>,
}

impl Entry {
    /// The lesser of its fee rate and that of its ancestors (`core:src/node/mini_miner.cpp:184-188`).
    fn min_feerate(&self) -> FeeFrac {
        let own = FeeFrac::new(self.fee, int(self.size));
        let ancestors = FeeFrac::new(self.fee_with_ancestors, int(self.size_with_ancestors));
        if by_ratio_neg_size(&own, &ancestors).is_lt() {
            own
        } else {
            ancestors
        }
    }
}

/// `ByRatioNegSize` (`core:src/util/feefrac.h:288-311`).
fn by_ratio_neg_size(a: &FeeFrac, b: &FeeFrac) -> Ordering {
    a.cmp_by_ratio(b).then_with(|| b.size.cmp(&a.size))
}

/// Everything that is reached from `from`, itself among it.
fn reach(from: &Txid, step: impl Fn(&Txid) -> Vec<Txid>) -> BTreeSet<Txid> {
    let mut reached = BTreeSet::from([*from]);
    let mut left = vec![*from];
    while let Some(txid) = left.pop() {
        for next in step(&txid) {
            if reached.insert(next) {
                left.push(next);
            }
        }
    }
    reached
}

/// `MiniMiner`. `Debug` shows nothing of it.
pub struct MiniMiner {
    /// `m_ready_to_calculate`.
    ready: bool,
    /// `m_requested_outpoints_by_txid`.
    requested: BTreeMap<Txid, Vec<OutPoint>>,
    /// `m_bump_fees`.
    bump_fees: BTreeMap<OutPoint, i64>,
    /// `m_entries_by_txid`.
    entries: BTreeMap<Txid, Entry>,
    /// `m_descendant_set_by_txid`: each has itself among them.
    descendants: BTreeMap<Txid, BTreeSet<Txid>>,
}

impl fmt::Debug for MiniMiner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MiniMiner(<redacted>)")
    }
}

impl MiniMiner {
    /// `MiniMiner(mempool, outpoints)` (`core:src/node/mini_miner.cpp:24-131`).
    ///
    /// `in_mempool` has the transactions of `outpoints` that the mempool has. `cluster` has their clusters, whole; `None` when
    /// they are too many transactions. `spenders` has the transactions of the mempool that spend some of `outpoints`.
    pub fn new(
        outpoints: &[OutPoint],
        cluster: Option<&Cluster>,
        in_mempool: &BTreeSet<Txid>,
        spenders: &BTreeMap<OutPoint, Txid>,
    ) -> Self {
        let mut miner = Self {
            ready: true,
            requested: BTreeMap::new(),
            bump_fees: BTreeMap::new(),
            entries: BTreeMap::new(),
            descendants: BTreeMap::new(),
        };
        for outpoint in outpoints {
            if in_mempool.contains(&outpoint.txid) {
                miner
                    .requested
                    .entry(outpoint.txid)
                    .or_default()
                    .push(*outpoint);
            } else {
                miner.bump_fees.insert(*outpoint, 0);
            }
        }
        if miner.requested.is_empty() {
            return miner;
        }
        let Some(cluster) = cluster.filter(|cluster| cluster.len() <= MAX_TRANSACTIONS) else {
            miner.ready = false;
            return miner;
        };
        let mut children: BTreeMap<Txid, Vec<Txid>> = BTreeMap::new();
        for (txid, tx) in cluster {
            for parent in &tx.parents {
                children.entry(*parent).or_default().push(*txid);
            }
        }
        let descendants_of =
            |txid: &Txid| reach(txid, |txid| children.get(txid).cloned().unwrap_or_default());
        // What the caller replaces goes with its descendants.
        let mut to_be_replaced: BTreeSet<Txid> = BTreeSet::new();
        for outpoint in miner.requested.values().flatten() {
            if let Some(spender) = spenders.get(outpoint)
                && cluster.contains_key(spender)
            {
                to_be_replaced.extend(descendants_of(spender));
            }
        }
        for (txid, tx) in cluster {
            if to_be_replaced.contains(txid) {
                // "spending this UTXO is impossible as it will no longer exist after the replacement"
                for outpoint in miner.requested.remove(txid).unwrap_or_default() {
                    miner.bump_fees.insert(outpoint, 0);
                }
                continue;
            }
            let ancestors = reach(txid, |txid| {
                cluster.get(txid).map_or_else(Vec::new, |tx| {
                    tx.parents
                        .iter()
                        .filter(|parent| cluster.contains_key(parent))
                        .copied()
                        .collect()
                })
            });
            let mut entry = Entry {
                size: tx.size,
                fee: tx.modified_fee,
                size_with_ancestors: 0,
                fee_with_ancestors: 0,
                parents: tx.parents.clone(),
            };
            for ancestor in ancestors.iter().filter_map(|txid| cluster.get(txid)) {
                entry.add_ancestor(ancestor.size, ancestor.modified_fee);
            }
            miner.entries.insert(*txid, entry);
            let mut kept = descendants_of(txid);
            kept.retain(|txid| !to_be_replaced.contains(txid));
            miner.descendants.insert(*txid, kept);
        }
        // A transaction that is in the mempool is in its cluster. One that has gone since needs nothing.
        for txid in in_mempool {
            if !cluster.contains_key(txid) {
                for outpoint in miner.requested.remove(txid).unwrap_or_default() {
                    miner.bump_fees.insert(outpoint, 0);
                }
            }
        }
        miner
    }

    /// The ancestors that are left, itself among them.
    fn ancestors(&self, txid: &Txid) -> BTreeSet<Txid> {
        reach(txid, |txid| {
            self.entries.get(txid).map_or_else(Vec::new, |entry| {
                entry
                    .parents
                    .iter()
                    .filter(|parent| self.entries.contains_key(parent))
                    .copied()
                    .collect()
            })
        })
    }

    /// `DeleteAncestorPackage` (`core:src/node/mini_miner.cpp:199-229`).
    fn delete_ancestor_package(&mut self, ancestors: &BTreeSet<Txid>) {
        for txid in ancestors {
            let Some((size, fee)) = self.entries.get(txid).map(|entry| (entry.size, entry.fee))
            else {
                continue;
            };
            for descendant in self.descendants.remove(txid).unwrap_or_default() {
                if let Some(entry) = self.entries.get_mut(&descendant) {
                    entry.add_ancestor(size.saturating_neg(), fee.saturating_neg());
                }
            }
        }
        for txid in ancestors {
            self.entries.remove(txid);
        }
    }

    /// `BuildMockTemplate` (`core:src/node/mini_miner.cpp:244-300`) up to a fee rate. Core sorts all entries and takes the first.
    fn build_mock_template(&mut self, target_feerate: FeeRate) {
        loop {
            // "Compare by min(ancestor feerate, individual feerate), then txid"
            let best = self.entries.iter().max_by(|(a, one), (b, other)| {
                by_ratio_neg_size(&one.min_feerate(), &other.min_feerate()).then_with(|| b.cmp(a))
            });
            let Some((best, entry)) = best else { break };
            if entry.fee_with_ancestors < target_feerate.fee(int(entry.size_with_ancestors)) {
                break;
            }
            let ancestors = self.ancestors(best);
            self.delete_ancestor_package(&ancestors);
        }
        self.ready = false;
    }

    /// `CalculateBumpFees` (`core:src/node/mini_miner.cpp:309-387`). Empty when they cannot be calculated.
    pub fn bump_fees(mut self, target_feerate: FeeRate) -> BTreeMap<OutPoint, i64> {
        if !self.ready {
            return BTreeMap::new();
        }
        self.build_mock_template(target_feerate);
        for (txid, outpoints) in std::mem::take(&mut self.requested) {
            let bump_fee = match self.entries.get(&txid) {
                // It is in the block.
                None => 0,
                Some(entry) => {
                    let with_ancestors = target_feerate
                        .fee(int(entry.size_with_ancestors))
                        .saturating_sub(entry.fee_with_ancestors);
                    let individual = target_feerate
                        .fee(int(entry.size))
                        .saturating_sub(entry.fee);
                    with_ancestors.max(individual)
                }
            };
            for outpoint in outpoints {
                self.bump_fees.insert(outpoint, bump_fee);
            }
        }
        self.bump_fees
    }

    /// `CalculateTotalBumpFees` (`core:src/node/mini_miner.cpp:389-428`). `None` when it cannot be calculated.
    pub fn total_bump_fees(mut self, target_feerate: FeeRate) -> Option<i64> {
        if !self.ready {
            return None;
        }
        self.build_mock_template(target_feerate);
        let mut ancestors: BTreeSet<Txid> = BTreeSet::new();
        for txid in self.requested.keys() {
            if self.entries.contains_key(txid) {
                ancestors.extend(self.ancestors(txid));
            }
        }
        let (mut size, mut fee) = (0i64, 0i64);
        for entry in ancestors.iter().filter_map(|txid| self.entries.get(txid)) {
            size = size.saturating_add(entry.size);
            fee = fee.saturating_add(entry.fee);
        }
        Some(target_feerate.fee(int(size)).saturating_sub(fee))
    }
}

impl Entry {
    /// `UpdateAncestorState`.
    fn add_ancestor(&mut self, size: i64, fee: i64) {
        self.size_with_ancestors = self.size_with_ancestors.saturating_add(size);
        self.fee_with_ancestors = self.fee_with_ancestors.saturating_add(fee);
    }
}
