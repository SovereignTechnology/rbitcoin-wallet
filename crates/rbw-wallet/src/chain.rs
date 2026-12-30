//! What the wallet asks of the chain, and what the chain tells it: the part of `interfaces::Chain`
//! (`core:src/interfaces/chain.h`) that `CWallet` and its RPCs call, as `spec/04a` has it.
//!
//! `rbw-walletd` answers it from the node; the tests from a played chain. Core's chain is in the same process and always
//! answers. Ours can be away, so every question can fail with a [`ChainError`].
//!
//! # Locks
//!
//! A question is asked with the wallet's lock held, except [`Chain::wait_for_notifications_if_tip_changed`] (Core asserts
//! the lock is not held, `core:src/wallet/wallet.cpp:1651-1659`). An implementation never calls back into the wallet from
//! another method than that one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use rbw_coinselect::FeeRate;
use rbw_keys::transaction::OutPoint;
use rbw_keys::{Transaction, TxOut, Txid};
use rbw_signerlink::Signer;
use rbw_walletdb::records::Locator;
use rbw_walletdb::wallet_tx::BlockHash;

use crate::wallet::Wallet;

/// `TIMESTAMP_WINDOW` (`core:src/chain.h:29-37`): how far a block's time can be from the time of its transactions.
pub const TIMESTAMP_WINDOW: i64 = 2 * 60 * 60;

/// The chain did not answer. The text is for the caller of the RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// It can answer later: code -28, on which clients ask again (`spec/04a` CC-306).
    Away(String),
    /// What the wallet needs of it does not come back, however often it is asked: code -4 (`spec/04a` CC-307).
    Lost(String),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Away(text) | Self::Lost(text)) = self;
        f.write_str(text)
    }
}

impl std::error::Error for ChainError {}

/// What is known of a block: `FoundBlock` (`core:src/interfaces/chain.h:51-79`), with what is filled by
/// `core:src/node/interfaces.cpp:449-466`. The locator and the block itself are asked for on their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundBlock {
    /// The block's hash.
    pub hash: BlockHash,
    /// Its height.
    pub height: i32,
    /// Its time.
    pub time: i64,
    /// The greatest time among it and its ancestors.
    pub max_time: i64,
    /// The median time past.
    pub mtp_time: i64,
    /// It is in the active chain.
    pub in_active_chain: bool,
    /// The next block of the active chain, when it is in it and not the tip.
    pub next: Option<BlockHash>,
}

/// `findCommonAncestor`'s answer (`core:src/node/interfaces.cpp:633-645`). It finds what it finds: a missing ancestor does not
/// hide the blocks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommonAncestor {
    /// The last common ancestor.
    pub ancestor: Option<FoundBlock>,
    /// The first block.
    pub block1: Option<FoundBlock>,
    /// The second block.
    pub block2: Option<FoundBlock>,
}

/// `interfaces::BlockInfo` (`core:src/kernel/chain.h:20-33`), as far as the wallet reads it.
#[derive(Clone)]
pub struct BlockInfo<'a> {
    /// The block's hash.
    pub hash: BlockHash,
    /// Its parent's; `None` for the genesis block.
    pub prev_hash: Option<BlockHash>,
    /// Its height.
    pub height: i32,
    /// Its transactions. Core asserts that they are there.
    pub transactions: &'a [Transaction],
    /// Its own time.
    pub time: i64,
    /// The greatest time among it and its ancestors.
    pub chain_time_max: i64,
}

impl fmt::Debug for BlockInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockInfo")
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

/// Blocks in a row from before the wallet's birth, which it is told of without anybody reading them (`spec/04` CS-033).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldBlocks {
    /// The last of them.
    pub last: BlockHash,
    /// Its height.
    pub height: i32,
    /// How many they are.
    pub count: u64,
    /// The greatest time among the last one and its ancestors.
    pub chain_time_max: i64,
}

/// `MemPoolRemovalReason` (`core:src/kernel/mempool_removal_reason.h:13-20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalReason {
    /// Expired from the mempool.
    Expiry,
    /// Removed to keep the mempool's size.
    SizeLimit,
    /// Removed for a reorganization.
    Reorg,
    /// Removed for a block.
    Block,
    /// Removed for conflict with a transaction of a block.
    Conflict,
    /// Removed for a replacement.
    Replaced,
}

/// `node::TxBroadcast` (`core:src/node/types.h:35-43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxBroadcast {
    /// Into the mempool and to all peers.
    MempoolAndBroadcastToAll,
    /// Into the mempool and to nobody.
    MempoolNoBroadcast,
    /// Not into the mempool, and to a few peers on privacy networks.
    NoMempoolPrivateBroadcast,
}

/// `RBFTransactionState` (`core:src/policy/rbf.h:29-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbfState {
    /// It does not signal and is not in the mempool.
    Unknown,
    /// It or an ancestor in the mempool signals.
    ReplaceableBip125,
    /// Neither does.
    Final,
}

/// What `getTransactionAncestry` answers (`core:src/node/interfaces.cpp:698-703`): zeros for what is not in the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ancestry {
    /// How many ancestors, itself among them.
    pub ancestors: u64,
    /// How many transactions its cluster has.
    pub cluster_count: u64,
    /// The virtual size of the ancestors.
    pub ancestor_size: u64,
    /// Their fees, with deltas.
    pub ancestor_fees: i64,
}

/// What `getPackageLimits` answers (`core:src/node/interfaces.cpp:724-732`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageLimits {
    /// `limit_ancestor_count`.
    pub ancestors: u32,
    /// `limit_descendant_count`.
    pub descendants: u32,
}

/// A fee rate that a node expects to be enough: `FeeRateEstimation` (`core:src/util/fees.h:47-64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeRateEstimation {
    /// Satoshis per 1000 virtual bytes.
    pub fee_rate: i64,
    /// The target it is for.
    pub returned_target: i32,
}

/// An output of the chain or the mempool: `Coin` (`core:src/coins.h`), as far as `findCoins` is used for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coin {
    /// The output.
    pub out: TxOut,
    /// The height of its block; `MEMPOOL_HEIGHT`, 0x7fffffff, for an output of the mempool.
    pub height: u32,
    /// It is a coinbase's.
    pub coinbase: bool,
}

/// `interfaces::Chain`, as far as it is called here. `spec/04a` section 1 says how each answer is made.
pub trait Chain: Send + Sync {
    /// `getHeight`: the height of the tip; `None` without a block.
    fn height(&self) -> Result<Option<i32>, ChainError>;

    /// `getBlockHash`: the block of the active chain at a height. Core asserts that there is one.
    fn block_hash(&self, height: i32) -> Result<Option<BlockHash>, ChainError>;

    /// `haveBlockOnDisk`.
    fn have_block_on_disk(&self, height: i32) -> Result<bool, ChainError>;

    /// `findLocatorFork`: the height of the first block of the locator that is in the active chain, else the genesis block's
    /// (`core:src/validation.cpp`, `FindForkInGlobalIndex`); `None` without a block.
    fn find_locator_fork(&self, locator: &Locator) -> Result<Option<i32>, ChainError>;

    /// `hasBlockFilterIndex` for the basic filters.
    fn has_block_filter_index(&self) -> Result<bool, ChainError>;

    /// `blockFilterMatchesAny`: `None` when there is no filter of that block.
    fn block_filter_matches_any(
        &self,
        block: &BlockHash,
        scripts: &BTreeSet<Vec<u8>>,
    ) -> Result<Option<bool>, ChainError>;

    /// `findBlock`.
    fn find_block(&self, hash: &BlockHash) -> Result<Option<FoundBlock>, ChainError>;

    /// `findBlock` for `FoundBlock::locator`.
    fn locator(&self, hash: &BlockHash) -> Result<Option<Locator>, ChainError>;

    /// `findBlock` for `FoundBlock::data`: the transactions of a block; `None` when the block is not known or cannot be read.
    fn block(&self, hash: &BlockHash) -> Result<Option<Vec<Transaction>>, ChainError>;

    /// `findFirstBlockWithTimeAndHeight`: the first block of the active chain whose `max_time` and height are at least these.
    fn find_first_block_with_time_and_height(
        &self,
        min_time: i64,
        min_height: i32,
    ) -> Result<Option<FoundBlock>, ChainError>;

    /// `findAncestorByHeight`.
    fn find_ancestor_by_height(
        &self,
        block: &BlockHash,
        height: i32,
    ) -> Result<Option<FoundBlock>, ChainError>;

    /// `findAncestorByHash`.
    fn find_ancestor_by_hash(
        &self,
        block: &BlockHash,
        ancestor: &BlockHash,
    ) -> Result<Option<FoundBlock>, ChainError>;

    /// `findCommonAncestor`.
    fn find_common_ancestor(
        &self,
        block1: &BlockHash,
        block2: &BlockHash,
    ) -> Result<CommonAncestor, ChainError>;

    /// `findCoins`: each output in its place, `None` for one that is not known or is spent.
    fn find_coins(&self, outputs: &[OutPoint]) -> Result<Vec<Option<Coin>>, ChainError>;

    /// Not Core's: transactions of the chain or the mempool, each in its place, `None` for one the node does not have
    /// (`getrawtransaction`, `spec/04a` section 1). A rescan reads the outputs that the wallet's transactions spend from
    /// them, spent or not (`spec/04` CS-042 rule 4), and a bump or a funding the inputs the wallet has no record of
    /// (`spec/03b` WT-411, WT-608): see [`outputs_of`].
    fn find_transactions(&self, txids: &[Txid]) -> Result<Vec<Option<Transaction>>, ChainError>;

    /// `guessVerificationProgress`. Only fractions of it are used, so it may count blocks (`spec/04a` CC-108).
    fn guess_verification_progress(&self, block: &BlockHash) -> Result<f64, ChainError>;

    /// `hasBlocks`: every block of this chain between the heights has its data.
    fn has_blocks(
        &self,
        block: &BlockHash,
        min_height: i32,
        max_height: Option<i32>,
    ) -> Result<bool, ChainError>;

    /// `isRBFOptIn`.
    fn is_rbf_opt_in(&self, tx: &Transaction) -> Result<RbfState, ChainError>;

    /// `isInMempool`.
    fn is_in_mempool(&self, txid: &Txid) -> Result<bool, ChainError>;

    /// `hasDescendantsInMempool`.
    fn has_descendants_in_mempool(&self, txid: &Txid) -> Result<bool, ChainError>;

    /// `broadcastTransaction`: the answer is whether the mempool took it, and if not, why.
    fn broadcast_transaction(
        &self,
        tx: &Transaction,
        max_tx_fee: i64,
        broadcast: TxBroadcast,
    ) -> Result<Result<(), String>, ChainError>;

    /// `getTransactionAncestry`.
    fn transaction_ancestry(&self, txid: &Txid) -> Result<Ancestry, ChainError>;

    /// `calculateIndividualBumpFees`: what each output costs to get to a fee rate with its ancestors. Empty when it cannot be
    /// calculated. [`crate::mini_miner`] calculates it.
    fn individual_bump_fees(
        &self,
        outpoints: &[OutPoint],
        target: FeeRate,
    ) -> Result<BTreeMap<OutPoint, i64>, ChainError>;

    /// `calculateCombinedBumpFee`: what they cost together. `None` when it cannot be calculated.
    fn combined_bump_fee(
        &self,
        outpoints: &[OutPoint],
        target: FeeRate,
    ) -> Result<Option<i64>, ChainError>;

    /// `getPackageLimits`: how many ancestors and descendants a transaction may have.
    fn package_limits(&self) -> Result<PackageLimits, ChainError>;

    /// `checkChainLimits`. The inner error is Core's text.
    fn check_chain_limits(&self, tx: &Transaction) -> Result<Result<(), String>, ChainError>;

    /// `getFeeRateEstimate`. `None` when there is none.
    fn fee_rate_estimate(
        &self,
        target: u32,
        conservative: bool,
    ) -> Result<Option<FeeRateEstimation>, ChainError>;

    /// `maximumFeeEstimationTargetBlocks`.
    fn maximum_fee_estimation_target_blocks(&self) -> Result<u32, ChainError>;

    /// `mempoolMinFee`, in satoshis per 1000 virtual bytes: zero while the mempool is not full.
    fn mempool_min_fee(&self) -> Result<i64, ChainError>;

    /// `relayMinFee`, in satoshis per 1000 virtual bytes.
    fn relay_min_fee(&self) -> Result<i64, ChainError>;

    /// `relayIncrementalFee`, in satoshis per 1000 virtual bytes.
    fn relay_incremental_fee(&self) -> Result<i64, ChainError>;

    /// `relayDustFee`, in satoshis per 1000 virtual bytes.
    fn relay_dust_fee(&self) -> Result<i64, ChainError>;

    /// `havePruned`.
    fn have_pruned(&self) -> Result<bool, ChainError>;

    /// `getPruneHeight`.
    fn prune_height(&self) -> Result<Option<i32>, ChainError>;

    /// `isReadyToBroadcast`.
    fn is_ready_to_broadcast(&self) -> Result<bool, ChainError>;

    /// `isInitialBlockDownload`.
    fn is_initial_block_download(&self) -> Result<bool, ChainError>;

    /// `shutdownRequested`: of the wallet's process.
    fn shutdown_requested(&self) -> bool;

    /// `initMessage`.
    fn init_message(&self, message: &str);

    /// `handleNotifications`: from now on every change of the chain and the mempool becomes a call of the wallet's. Calls wait
    /// until the wallet's lock is free, which the caller holds. The implementation keeps no more than a [`std::sync::Weak`] of
    /// the wallet between calls.
    fn handle_notifications(&self, wallet: &Arc<Wallet>) -> Result<(), ChainError>;

    /// The end of it: `Handler::disconnect` and `waitForNotifications` (`core:src/wallet/wallet.cpp:4666-4673`). When it returns,
    /// no call runs and none comes. Also without [`Chain::handle_notifications`] before it.
    fn stop_notifications(&self);

    /// `waitForNotificationsIfTipChanged`: returns when the wallet was told everything up to the tip of now, unless the tip is
    /// `old_tip`.
    fn wait_for_notifications_if_tip_changed(&self, old_tip: &BlockHash) -> Result<(), ChainError>;

    /// `requestMempoolTransactions`: gives every transaction of the mempool to `deliver`, which asks the chain in turn. It is called
    /// with the wallet's lock held, and answers what [`Wallet::touches`] says of the transaction once the wallet has seen it.
    fn request_mempool_transactions(
        &self,
        deliver: &mut dyn FnMut(&Transaction) -> bool,
    ) -> Result<(), ChainError>;

    /// `hasAssumedValidChain`. The node has no snapshots (`spec/04a` CC-119).
    fn has_assumed_valid_chain(&self) -> Result<bool, ChainError> {
        Ok(false)
    }
}

/// Outputs, spent or not, read from the transactions that made them ([`Chain::find_transactions`]), each in its place:
/// `None` for one whose transaction the node does not give, or gives with another txid. The node cannot misstate such an
/// output, since its value and script are part of the transaction the txid names (`spec/03b` WT-608, `spec/04` CS-042
/// rule 4).
pub fn outputs_of(
    chain: &dyn Chain,
    outputs: &[OutPoint],
) -> Result<Vec<Option<TxOut>>, ChainError> {
    let txids: Vec<Txid> = outputs
        .iter()
        .map(|output| output.txid)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if txids.is_empty() {
        return Ok(Vec::new());
    }
    let found = chain.find_transactions(&txids)?;
    let made: BTreeMap<Txid, Transaction> = txids
        .into_iter()
        .zip(found)
        .filter_map(|(txid, tx)| tx.filter(|tx| tx.txid() == txid).map(|tx| (txid, tx)))
        .collect();
    Ok(outputs
        .iter()
        .map(|output| {
            let tx = made.get(&output.txid)?;
            tx.outputs.get(usize::try_from(output.index).ok()?).cloned()
        })
        .collect())
}

/// What the wallet takes from its process: clocks, random bytes, `-walletnotify` and `-signer`.
pub trait Host: Send + Sync {
    /// `GetTime`, the mockable clock, in seconds (`spec/04a` CC-701).
    fn time(&self) -> i64;

    /// The steady clock, from any beginning, in milliseconds.
    fn steady_millis(&self) -> u64;

    /// Fills `out` with random bytes for keys (`GetStrongRandBytes`).
    fn random(&self, out: &mut [u8]);

    /// `LogDebug` in a category of Core's (`core:src/logging/categories.h`).
    fn log_debug(&self, category: &'static str, text: String) {
        let _ = (category, text);
    }

    /// `-walletnotify` (`core:src/wallet/wallet.cpp:1173-1199`), when it is set: a transaction came in or changed, and the
    /// block it is in. Core's command is the launcher's, which makes it and runs it.
    fn wallet_notify(&self, txid: &Txid, block: Option<(BlockHash, i32)>);

    /// The external signer, when `-signer` is set. The launcher runs it (`spec/07` LA-121).
    fn signer(&self) -> Option<&dyn Signer> {
        None
    }

    /// Whether a signer may answer with the PSBT of another transaction, as Core lets it. Never in the product (`spec/06` SE-033).
    fn signer_any_transaction(&self) -> bool {
        false
    }
}
