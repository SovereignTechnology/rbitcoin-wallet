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

/// The longest wait of [`WalletChain::wait_for_tip`]. A longer one is cut to it.
pub const WAIT_MAX: Duration = Duration::from_secs(60);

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

/// What a wallet process asks: the chain, how far the node is, the mempool, fees, and to have a transaction sent. No
/// other process may ask these (`spec/04` CS-086).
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

    /// What is in the mempool; `None` while the node has none to show.
    fn mempool(&self) -> Result<Option<Mempool>, QueryError>;

    /// The transactions among these, at most [`TRANSACTIONS_MAX`] of them, each in its place.
    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError>;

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

    /// Whether the node makes basic filters of its blocks. It may not be done with all of them.
    fn has_filters(&self) -> Result<bool, QueryError>;

    /// The filters of a block and of those that follow it on the active chain, at most `count` and [`FILTERS_MAX`]. Only its
    /// own when it is not on the active chain, and none when the node does not know it.
    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError>;

    /// Hands a transaction to the node (`sendrawtransaction`): at any fee, or at no more than the node's own limit.
    fn broadcast(
        &self,
        transaction: &RawTransaction,
        any_fee: bool,
    ) -> Result<Broadcast, QueryError>;
}
