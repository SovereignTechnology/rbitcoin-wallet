//! A transaction of the wallet: `CWalletTx` (`core:src/wallet/transaction.h:193-428`, `core:src/wallet/transaction.cpp`). What is stored is
//! [`rbw_walletdb::wallet_tx::WalletTx`]; here is what is only in memory, and what changes both.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::ops::{Deref, DerefMut};

use rbw_keys::{Transaction, Txid};
use rbw_walletdb::sqlite::BatchError;
use rbw_walletdb::wallet_batch::WalletBatch;
pub use rbw_walletdb::wallet_tx::{BlockHash, TxState, WalletTx as StoredTx};

use crate::chain::{Chain, ChainError};
use crate::error::WalletError;

/// `SyncTxState` (`core:src/wallet/transaction.h:84`): the states the chain reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncTxState {
    /// In a block of the active chain.
    Confirmed {
        /// The block.
        block: BlockHash,
        /// Its height.
        height: i32,
        /// The position in it.
        position: i32,
    },
    /// In the mempool.
    InMempool,
    /// In neither.
    Inactive {
        /// Given up.
        abandoned: bool,
    },
}

impl From<SyncTxState> for TxState {
    fn from(state: SyncTxState) -> Self {
        match state {
            SyncTxState::Confirmed {
                block,
                height,
                position,
            } => Self::Confirmed {
                block,
                height,
                position,
            },
            SyncTxState::InMempool => Self::InMempool,
            SyncTxState::Inactive { abandoned } => Self::Inactive { abandoned },
        }
    }
}

/// `TxStateString` (`core:src/wallet/transaction.h:127-130`), with the texts of the states' `toString`.
pub fn tx_state_string(state: TxState) -> String {
    match state {
        TxState::Confirmed {
            block,
            height,
            position,
        } => format!("Confirmed (block={block}, height={height}, index={position})"),
        TxState::InMempool => "InMempool".to_owned(),
        TxState::BlockConflicted { block, height } => {
            format!("BlockConflicted (block={block}, height={height})")
        }
        TxState::Inactive { abandoned } => {
            format!("Inactive (abandoned={})", i32::from(abandoned))
        }
        TxState::Unrecognized { block, index } => {
            format!("Unrecognized (block={block}, index={index})")
        }
    }
}

/// Which alternative of the variant a state is: `TxState::index()`.
fn alternative(state: TxState) -> u8 {
    match state {
        TxState::Confirmed { .. } => 0,
        TxState::InMempool => 1,
        TxState::BlockConflicted { .. } => 2,
        TxState::Inactive { .. } => 3,
        TxState::Unrecognized { .. } => 4,
    }
}

/// `CachableAmount` (`core:src/wallet/transaction.h:135-166`).
#[derive(Debug, Default)]
pub struct CachableAmount {
    avoid_reuse: Cell<Option<i64>>,
    all: Cell<Option<i64>>,
}

impl CachableAmount {
    fn reset(&self) {
        self.avoid_reuse.set(None);
        self.all.set(None);
    }

    /// `Set`.
    pub fn set(&self, avoid_reuse: bool, value: i64) {
        if avoid_reuse {
            self.avoid_reuse.set(Some(value));
        } else {
            self.all.set(Some(value));
        }
    }

    /// `Get`, `None` when it is not cached.
    pub fn get(&self, avoid_reuse: bool) -> Option<i64> {
        if avoid_reuse {
            self.avoid_reuse.get()
        } else {
            self.all.get()
        }
    }
}

/// A transaction of the wallet. `Debug` shows nothing of it.
pub struct WalletTx {
    stored: StoredTx,
    /// `mempool_conflicts`: transactions of the mempool in conflict with it or an ancestor.
    pub mempool_conflicts: BTreeSet<Txid>,
    /// `truc_child_in_mempool`.
    pub truc_child_in_mempool: Option<Txid>,
    /// `m_amounts[DEBIT]`.
    pub debit: CachableAmount,
    /// `m_amounts[CREDIT]`.
    pub credit: CachableAmount,
    /// `m_is_cache_empty`.
    pub is_cache_empty: Cell<bool>,
    /// `fChangeCached` and `nChangeCached`.
    pub change_cached: Cell<Option<i64>>,
    /// `m_cached_from_me`.
    pub cached_from_me: Cell<Option<bool>>,
}

impl fmt::Debug for WalletTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WalletTx(<redacted>)")
    }
}

impl Deref for WalletTx {
    type Target = StoredTx;

    fn deref(&self) -> &StoredTx {
        &self.stored
    }
}

impl DerefMut for WalletTx {
    fn deref_mut(&mut self) -> &mut StoredTx {
        &mut self.stored
    }
}

impl From<StoredTx> for WalletTx {
    fn from(stored: StoredTx) -> Self {
        Self {
            stored,
            mempool_conflicts: BTreeSet::new(),
            truc_child_in_mempool: None,
            debit: CachableAmount::default(),
            credit: CachableAmount::default(),
            is_cache_empty: Cell::new(true),
            change_cached: Cell::new(None),
            cached_from_me: Cell::new(None),
        }
    }
}

impl WalletTx {
    /// `CWalletTx(tx, state)` (`core:src/wallet/transaction.h:239-245`).
    pub fn new(tx: Transaction, state: TxState) -> Self {
        StoredTx::new(tx, state).into()
    }

    /// The stored part.
    pub fn stored(&self) -> &StoredTx {
        &self.stored
    }

    /// `Update` (`core:src/wallet/transaction.cpp:55-96`): a new state, and a witness variant that may be new. The answer is
    /// whether anything changed.
    ///
    /// Core asserts that a state of the same kind is the same state; ours is an error. A transaction of another
    /// txid changes nothing, as in Core.
    pub fn update(
        &mut self,
        tx: &Transaction,
        new_state: TxState,
        batch: &mut WalletBatch<'_>,
        mut metadata_changed: bool,
    ) -> Result<bool, WalletError> {
        let wtxid = tx.wtxid();
        let Ok(new_variant) = self.stored.add_variant(tx.clone()) else {
            return Ok(false);
        };
        if new_variant {
            written(|| batch.write_wtx_variant(tx))?;
        }
        if alternative(new_state) == alternative(self.state) {
            if new_state.stored() != self.state.stored() {
                return Err(WalletError::internal(
                    "A transaction was given another state of the same kind",
                ));
            }
        } else {
            self.state = new_state;
            if self.is_confirmed() {
                self.stored.set_canonical(wtxid);
            }
            metadata_changed = true;
        }
        if !self.is_confirmed() && self.stored.recompute_canonical() {
            metadata_changed = true;
        }
        if metadata_changed {
            written(|| batch.write_tx_metadata(&self.stored))?;
        }
        Ok(new_variant || metadata_changed)
    }

    /// `updateState` (`core:src/wallet/transaction.cpp:30-53`): the heights of the blocks of its state, and inactive when the block is not
    /// in the active chain.
    pub fn update_state(&mut self, chain: &dyn Chain) -> Result<(), ChainError> {
        update_stored_state(&mut self.stored, chain)
    }

    /// `MarkDirty` (`core:src/wallet/transaction.h:360-367`).
    pub fn mark_dirty(&self) {
        self.debit.reset();
        self.credit.reset();
        self.change_cached.set(None);
        self.is_cache_empty.set(true);
        self.cached_from_me.set(None);
    }

    /// `IsMalleation` (`core:src/wallet/transaction.cpp:14-17`).
    pub fn is_malleation(&self, other: &Self) -> bool {
        self.tx().equals(other.tx(), false, false)
    }

    /// `InMempool`.
    pub fn in_mempool(&self) -> bool {
        matches!(self.state, TxState::InMempool)
    }

    /// `GetTxTime` (`core:src/wallet/transaction.cpp:24-28`).
    pub fn tx_time(&self) -> i64 {
        i64::from(match self.time_smart {
            0 => self.time_received,
            time => time,
        })
    }

    /// `isMempoolConflicted`.
    pub fn is_mempool_conflicted(&self) -> bool {
        !self.mempool_conflicts.is_empty()
    }

    /// `isBlockConflicted`.
    pub fn is_block_conflicted(&self) -> bool {
        matches!(self.state, TxState::BlockConflicted { .. })
    }

    /// `isUnconfirmed` (`core:src/wallet/transaction.h:388`).
    pub fn is_unconfirmed(&self) -> bool {
        !self.is_abandoned()
            && !self.is_block_conflicted()
            && !self.is_mempool_conflicted()
            && !self.is_confirmed()
    }

    /// `isConfirmed`.
    pub fn is_confirmed(&self) -> bool {
        matches!(self.state, TxState::Confirmed { .. })
    }

    /// `IsCoinBase`.
    pub fn is_coin_base(&self) -> bool {
        self.tx().is_coin_base()
    }
}

/// What the time of a transaction that comes in with its block is made from (`ComputeTimeSmart`,
/// `core:src/wallet/wallet.cpp:2851-2900`). Core looks it up in its index. Here whoever has the block says it, because
/// nothing is asked of the node once the wallet began to change (`spec/04` CS-029).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockTime {
    /// The block is a new one: its own time.
    New(i64),
    /// A rescan reads an old block: the greatest time among it and its ancestors.
    Rescanned(i64),
}

/// [`WalletTx::update_state`], for one that was just read.
pub fn update_stored_state(tx: &mut StoredTx, chain: &dyn Chain) -> Result<(), ChainError> {
    let inactive = TxState::Inactive { abandoned: false };
    tx.state = match tx.state {
        TxState::Confirmed {
            block, position, ..
        } => match chain.find_block(&block)? {
            Some(found) if found.in_active_chain => TxState::Confirmed {
                block,
                height: found.height,
                position,
            },
            _ => inactive,
        },
        TxState::BlockConflicted { block, .. } => match chain.find_block(&block)? {
            Some(found) if found.in_active_chain => TxState::BlockConflicted {
                block,
                height: found.height,
            },
            _ => inactive,
        },
        state => state,
    };
    if !matches!(tx.state, TxState::Confirmed { .. }) {
        tx.recompute_canonical();
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// No transaction can be written in this thread, as when the disk is full.
    pub(crate) static WRITES_FAIL: Cell<bool> = const { Cell::new(false) };
}

/// Writes something of a transaction that memory has already. When that fails, for example on a full disk, the process
/// has to end, and the next one reads the file (`spec/04` CS-029).
pub(crate) fn written(write: impl FnOnce() -> Result<(), BatchError>) -> Result<(), WalletError> {
    #[cfg(test)]
    if WRITES_FAIL.get() {
        return Err(NOT_WRITTEN);
    }
    write().map_err(|_| NOT_WRITTEN)
}

const NOT_WRITTEN: WalletError = WalletError::Fatal(
    "A transaction could not be written to the wallet file. The wallet is closed and has to be loaded again",
);
