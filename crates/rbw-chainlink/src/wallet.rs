//! What a wallet process asks beyond the chain itself (step W4 of `docs/m1-plan.md`).

use std::fmt;
use std::time::Duration;

use crate::block::RawTransaction;
use crate::error::QueryError;
use crate::filter::BasicFilter;
use crate::hash::{BlockHash, OutPoint, Txid};
use crate::source::ChainSource;

/// How many transactions one question may ask for: a transaction of the mempool is at most 400,000 bytes
/// (`core:src/policy/policy.h:38`, weight), so that the answer stays far below the length of a frame.
pub const TRANSACTIONS_MAX: usize = 100;

/// How many mempool entries one question may ask for: what a batch to the node holds (`spec/04` CS-081).
pub const ENTRIES_MAX: usize = 1000;

/// How many filters one question may ask for. A filter has some 20 bits for each script that a block's outputs have or its
/// inputs spend, so that a full block's is at most about 300 kB and as a rule a tenth of that.
pub const FILTERS_MAX: u32 = 50;

/// How many ancestors one question may ask for: 1000 hashes and times are some 40 kB.
pub const ANCESTORS_MAX: u32 = 1000;

/// The longest wait of [`WalletChain::wait_for_tip`]. A longer one is cut to it.
pub const WAIT_MAX: Duration = Duration::from_secs(60);

/// An ancestor of a block, as [`WalletChain::ancestors`] gives it. `Debug` shows nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ancestor {
    /// Its hash.
    pub hash: BlockHash,
    /// The greatest time among it and its ancestors ([`WalletChain::max_time`]).
    pub max_time: i64,
}

impl fmt::Debug for Ancestor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ancestor").finish_non_exhaustive()
    }
}

/// How far the node is. Its members are read one after another: they can be of two tips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainState {
    /// The height of the tip.
    pub blocks: u32,
    /// The height of the best header.
    pub headers: u32,
    /// The node's initial block download.
    pub initial_download: bool,
    /// Whether the node prunes.
    pub pruned: bool,
    /// The lowest height with a full block, when the node says one.
    pub prune_height: Option<u32>,
}

/// What is in the mempool. `Debug` shows how much it is.
#[derive(Clone, PartialEq, Eq)]
pub struct Mempool {
    /// The number the node counts changes with. It begins again with every start of the node, and what the node loads
    /// from its disk does not count (`spec/04` CS-052).
    pub sequence: u64,
    /// The ids, in no order that says anything.
    pub txids: Vec<Txid>,
}

impl fmt::Debug for Mempool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mempool")
            .field("len", &self.txids.len())
            .finish_non_exhaustive()
    }
}

/// What the node says of a transaction in its mempool (`getmempoolentry`). Sizes are in virtual bytes, adjusted for
/// signature operations; fees are in satoshis, and all but `fee` have the deltas of `prioritisetransaction`. `Debug`
/// shows nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct MempoolEntry {
    /// The size.
    pub size: u64,
    /// The fee it pays.
    pub fee: i64,
    /// The fee it counts with.
    pub modified_fee: i64,
    /// How many ancestors are in the mempool, itself among them.
    pub ancestor_count: u64,
    /// Their size.
    pub ancestor_size: u64,
    /// Their fees.
    pub ancestor_fees: i64,
    /// How many descendants are in the mempool, itself among them.
    pub descendant_count: u64,
    /// Their size.
    pub descendant_size: u64,
    /// Their fees.
    pub descendant_fees: i64,
    /// When it came in, in seconds.
    pub time: i64,
    /// It or an ancestor in the mempool signals that it can be replaced.
    pub replaceable: bool,
    /// Its parents in the mempool.
    pub depends: Vec<Txid>,
    /// Its children in the mempool.
    pub spent_by: Vec<Txid>,
}

impl fmt::Debug for MempoolEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MempoolEntry").finish_non_exhaustive()
    }
}

/// What the node takes into its mempool (`getmempoolinfo`). Rates are in satoshis per 1000 virtual bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// The rate below which nothing gets in now.
    pub mempool_min_fee: i64,
    /// The rate below which nothing ever gets in.
    pub min_relay_fee: i64,
    /// What a replacement adds at least.
    pub incremental_relay_fee: i64,
    /// How many transactions a cluster may have.
    pub cluster_count: u64,
    /// How large a cluster may be, in virtual bytes.
    pub cluster_size: u64,
}

/// The node's answer to `estimatesmartfee`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeEstimate {
    /// The rate, in satoshis per 1000 virtual bytes; `None` when the node has no estimate.
    pub rate: Option<i64>,
    /// The target the answer is for.
    pub blocks: u32,
}

/// Whether the node took a transaction. `Debug` shows no text of the node.
#[derive(Clone, PartialEq, Eq)]
pub enum Broadcast {
    /// It is in the mempool.
    Accepted,
    /// It is not.
    Refused {
        /// The node's code.
        code: i32,
        /// Why, as the node says it: what `sendrawtransaction` would answer. At most [`REASON_MAX`] printable
        /// characters.
        reason: String,
    },
}

/// The longest reason of a refusal. What is longer is cut.
pub const REASON_MAX: usize = 500;

impl fmt::Debug for Broadcast {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted => f.write_str("Accepted"),
            Self::Refused { code, .. } => f
                .debug_struct("Refused")
                .field("code", code)
                .finish_non_exhaustive(),
        }
    }
}

/// A block, and its basic filter if the node has it now. `Debug` shows nothing of the block.
#[derive(Clone, PartialEq, Eq)]
pub struct BlockFilter {
    /// The block.
    pub block: BlockHash,
    /// Its filter.
    pub filter: Option<BasicFilter>,
}

impl fmt::Debug for BlockFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockFilter")
            .field("filter", &self.filter)
            .finish_non_exhaustive()
    }
}

/// What a wallet process asks beyond [`ChainSource`]: how far the node is, the mempool's entries, fees, and to have a
/// transaction sent. No other process may ask these (`spec/04` CS-086).
pub trait WalletChain: ChainSource {
    /// Returns when the tip that `rbw-chain` follows is another than `known`, at the latest after `wait`. It says only
    /// that it is time to look.
    fn wait_for_tip(&self, known: &BlockHash, wait: Duration) -> Result<(), QueryError>;

    /// How far the node is.
    fn state(&self) -> Result<ChainState, QueryError>;

    /// The greatest time among a block and its ancestors; `None` when the node does not know the block.
    fn max_time(&self, hash: &BlockHash) -> Result<Option<i64>, QueryError>;

    /// The first block of the active chain with at least this height and this [`WalletChain::max_time`].
    fn first_at_least(
        &self,
        min_time: i64,
        min_height: u32,
    ) -> Result<Option<BlockHash>, QueryError>;

    /// The ancestors of a block at the heights from `from` on, oldest first, as Core's `CBlockIndex::GetAncestor` has
    /// them, each with its [`WalletChain::max_time`]: at most `count`, and [`ANCESTORS_MAX`], and none above the block,
    /// which is its own ancestor at its height. None at all when `from` is above it.
    ///
    /// A block's ancestors never change, whatever the chain does, so `rbw-chain` answers this from the chain it has walked
    /// (`spec/04` CS-005), also for a block that has left the node's active chain since it was walked. `None` when that
    /// chain does not hold the block after it has been read on as far as the node's active chain has the block: the node
    /// does not know it, the block is not on the node's active chain, or that chain changed while it was being read.
    fn ancestors(
        &self,
        block: &BlockHash,
        from: u32,
        count: u32,
    ) -> Result<Option<Vec<Ancestor>>, QueryError>;

    /// The mempool's entries among these, at most [`ENTRIES_MAX`] of them, each in its place.
    fn mempool_entries(&self, txids: &[Txid]) -> Result<Vec<Option<MempoolEntry>>, QueryError>;

    /// The transactions of the cluster of one in the mempool, itself among them; `None` when it is not there.
    fn mempool_cluster(&self, txid: &Txid) -> Result<Option<Vec<Txid>>, QueryError>;

    /// The mempool's spenders of these outputs, at most [`crate::COINS_MAX`] of them, each in its place.
    fn spenders(&self, outputs: &[OutPoint]) -> Result<Vec<Option<Txid>>, QueryError>;

    /// What the node takes into its mempool.
    fn policy(&self) -> Result<Policy, QueryError>;

    /// The node's estimate for a target.
    fn fee_estimate(&self, target: u32, conservative: bool) -> Result<FeeEstimate, QueryError>;

    /// Hands a transaction to the node (`sendrawtransaction`): at any fee, or at no more than the node's own limit.
    fn broadcast(
        &self,
        transaction: &RawTransaction,
        any_fee: bool,
    ) -> Result<Broadcast, QueryError>;
}
