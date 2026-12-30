//! What the chain tells the wallet, and what the wallet sends again (`core:src/wallet/wallet.cpp:1458-1659`, `:2050-2191`).

use std::sync::atomic::Ordering;

use rbw_keys::{Transaction, Txid, params};

use super::{State, Storage, Wallet, Watched};
use crate::chain::{BlockInfo, Host, OldBlocks, RemovalReason, TxBroadcast};
use crate::error::WalletError;
use crate::transaction::{BlockTime, SyncTxState, TxState};

/// `GetDefaultNextResend` (`core:src/wallet/wallet.cpp:2120`): in 12 hours and up to 24 more.
pub(super) fn default_next_resend(host: &dyn Host) -> i64 {
    const DAY: u64 = 24 * 60 * 60;
    let mut bytes = [0u8; 8];
    host.random(&mut bytes);
    let more = u64::from_le_bytes(bytes)
        .checked_rem(DAY)
        .unwrap_or_default();
    host.time()
        .saturating_add(12 * 60 * 60)
        .saturating_add(i64::try_from(more).unwrap_or_default())
}

impl State {
    /// The part of `blockConnected` for blocks from before the wallet's birth: the wallet stands at the last of them.
    /// Counted and logged, so that a silent gap is visible (`spec/04` CS-033). `false`, and nothing done, when they are
    /// not that old.
    fn pass_over(&mut self, st: &Storage, old: &OldBlocks) -> bool {
        if !st.passes_over(old.chain_time_max) {
            return false;
        }
        self.set_last_block_processed_in_mem(old.height, old.last);
        if st
            .skipped_old_blocks
            .fetch_add(old.count, Ordering::Relaxed)
            == 0
        {
            st.wallet_log(format!(
                "Skipping blocks older than the wallet's birth: block {} at height {} and every one before it",
                old.last, old.height
            ));
        }
        true
    }

    /// `blockConnected` (`core:src/wallet/wallet.cpp:1570-1597`).
    fn block_connected(&mut self, st: &Storage, block: &BlockInfo<'_>) -> Result<(), WalletError> {
        let alone = OldBlocks {
            last: block.hash,
            height: block.height,
            count: 1,
            chain_time_max: block.chain_time_max,
        };
        if self.pass_over(st, &alone) {
            return Ok(());
        }
        self.set_last_block_processed_in_mem(block.height, block.hash);
        let skipped = st.skipped_old_blocks.swap(0, Ordering::Relaxed);
        if skipped > 0 {
            st.wallet_log(format!(
                "Skipped {skipped} blocks older than the wallet's birth"
            ));
        }

        // The wallet stands at this block now, and nobody tells it again. So it is read to its end or the process ends
        // (CS-029).
        let updated = self
            .take_block(st, block)
            .map_err(|error| match error {
                WalletError::Fatal(_) => error,
                other => {
                    st.wallet_log(format!(
                        "Block {} at height {} could not be read to its end: {other:?}",
                        block.hash, block.height
                    ));
                    WalletError::Fatal(
                        "A block could not be read to its end. The wallet is closed and has to be loaded again",
                    )
                }
            })?;
        if updated || self.best_block_is_due || block.height.checked_rem(144) == Some(0) {
            self.note_best_block(st);
        }
        Ok(())
    }

    /// Writes the best block down once the wallet stands at it. The file may stand at another block, an older one or one that
    /// has left the chain: the next process goes on from there. So a node that does not answer this fails nothing, nor does a
    /// file that takes no writes: nobody tells the wallet of the block again.
    fn note_best_block(&mut self, st: &Storage) {
        let written = self.write_best_block(st);
        self.best_block_is_due = written.is_err();
        if let Err(error) = written {
            st.wallet_log(format!(
                "The best block could not be written down at height {}: {error:?}",
                self.last_block_height()
            ));
        }
    }

    /// The transactions of a new block: whether one of them is the wallet's.
    fn take_block(&mut self, st: &Storage, block: &BlockInfo<'_>) -> Result<bool, WalletError> {
        let time = Some(BlockTime::New(block.time));
        let mut updated = false;
        for (position, tx) in (0i32..).zip(block.transactions) {
            let txid = tx.txid();
            let confirmed = SyncTxState::Confirmed {
                block: block.hash,
                height: block.height,
                position,
            };
            updated |= self.sync_transaction(st, tx, &txid, confirmed, time)?;
            self.tx_removed_from_mempool(st, tx, &txid, false)?;
        }
        Ok(updated)
    }

    /// `blockDisconnected` (`core:src/wallet/wallet.cpp:1599-1644`). Core asserts that the block has a parent.
    /// The disconnect is done from the wallet's own records, not from the block body, so a pruned node can
    /// disconnect a block it no longer holds (`spec/04` CS-023). `block.transactions` may be empty.
    fn block_disconnected(
        &mut self,
        st: &Storage,
        block: &BlockInfo<'_>,
    ) -> Result<(), WalletError> {
        // The wallet transactions this block confirmed, with their positions in it; the body is not needed.
        let disconnected: Vec<(Txid, Transaction, i32)> = self
            .txs
            .iter()
            .filter_map(|(txid, wtx)| match wtx.state {
                TxState::Confirmed {
                    block: hash,
                    position,
                    ..
                } if hash == block.hash => Some((*txid, wtx.tx().clone(), position)),
                _ => None,
            })
            .collect();
        for (txid, tx, position) in disconnected {
            let inactive = SyncTxState::Inactive {
                abandoned: position == 0,
            };
            self.sync_transaction(st, &tx, &txid, inactive, None)?;
        }
        // Lift every conflict this block caused, found by the block hash stored with each conflicted
        // transaction (CS-023).
        let conflicted: Vec<Txid> = self
            .txs
            .iter()
            .filter(|(_, wtx)| {
                matches!(wtx.state, TxState::BlockConflicted { block: hash, .. } if hash == block.hash)
            })
            .map(|(txid, _)| *txid)
            .collect();
        if !conflicted.is_empty() {
            let mut batch = st.batch()?;
            for txid in conflicted {
                self.recursive_update_tx_state(
                    Some(&mut batch),
                    &txid,
                    &mut |wtx| match wtx.state {
                        TxState::BlockConflicted { block: hash, .. } if hash == block.hash => {
                            wtx.state = TxState::Inactive { abandoned: false };
                            true.into()
                        }
                        _ => false.into(),
                    },
                )?;
            }
        }
        let previous = block
            .prev_hash
            .ok_or(WalletError::Internal("The genesis block was disconnected"))?;
        self.set_last_block_processed_in_mem(block.height.saturating_sub(1), previous);
        self.note_best_block(st);
        Ok(())
    }

    /// `SubmitTxMemoryPoolAndRelay` (`core:src/wallet/wallet.cpp:2050-2091`): whether the mempool took it, and if it was asked, why not.
    pub fn submit_tx(
        &mut self,
        st: &Storage,
        txid: &Txid,
        broadcast: TxBroadcast,
    ) -> Result<(bool, String), WalletError> {
        let refused = || Ok((false, String::new()));
        let Some(tx) = self.txs.get(txid) else {
            return refused();
        };
        if !st.broadcasts() || tx.is_abandoned() || tx.is_coin_base() || self.depth(tx) != 0 {
            return refused();
        }
        st.wallet_log(format!(
            "Submitting wtx {txid} {}",
            match broadcast {
                TxBroadcast::MempoolAndBroadcastToAll => "to mempool and for broadcast to peers",
                TxBroadcast::MempoolNoBroadcast => "to mempool without broadcast",
                TxBroadcast::NoMempoolPrivateBroadcast => {
                    "for private broadcast without adding to the mempool"
                }
            }
        ));
        let answer = st
            .chain
            .broadcast_transaction(tx.tx(), st.args.max_tx_fee, broadcast)?;
        match answer {
            Ok(()) => {
                if let Some(tx) = self.txs.get_mut(txid) {
                    tx.state = TxState::InMempool;
                }
                Ok((true, String::new()))
            }
            Err(text) => Ok((false, text)),
        }
    }

    /// The part of `ResubmitWalletTransactions` with the lock (`core:src/wallet/wallet.cpp:2155-2175`).
    pub(super) fn resubmit(
        &mut self,
        st: &Storage,
        broadcast: TxBroadcast,
        force: bool,
    ) -> Result<(), WalletError> {
        // Even when it is forced.
        if !st.broadcasts() {
            return Ok(());
        }
        // The node has no call that takes a transaction and keeps it to itself. So a load and an import give it nothing, but
        // on regtest, where Core's tests look for it; `maybe_resend` does later (`spec/03b` WT-706).
        if broadcast == TxBroadcast::MempoolNoBroadcast && *st.params != params::REGTEST {
            return Ok(());
        }
        let newest = st
            .best_block_time
            .load(Ordering::SeqCst)
            .saturating_sub(5 * 60);
        let mut to_submit: Vec<(i64, Txid)> = self
            .txs
            .values()
            .filter(|tx| tx.is_unconfirmed())
            .filter(|tx| force || i64::from(tx.time_received) <= newest)
            .map(|tx| (tx.order_pos, tx.txid()))
            .collect();
        to_submit.sort_unstable();
        to_submit.dedup_by_key(|(position, _)| *position);
        let mut submitted: u32 = 0;
        for (_, txid) in &to_submit {
            if self.submit_tx(st, txid, broadcast)?.0 {
                submitted = submitted.saturating_add(1);
            }
        }
        if submitted > 0 {
            st.wallet_log(format!(
                "ResubmitWalletTransactions: resubmit {submitted} unconfirmed transactions"
            ));
        }
        Ok(())
    }
}

impl Wallet {
    /// `blockConnected`.
    pub fn block_connected(&self, block: &BlockInfo<'_>) -> Result<(), WalletError> {
        let mut guard = self.lock();
        let (st, state) = guard.split();
        state.block_connected(st, block)
    }

    /// `blockConnected` for blocks that nobody read, because [`super::Shared::passes_over`] said so of the last one.
    /// Asked again with the lock: `false`, and the wallet stands where it stood, when an older key came into it
    /// meanwhile.
    pub fn blocks_passed_over(&self, old: &OldBlocks) -> bool {
        let mut guard = self.lock();
        let (st, state) = guard.split();
        state.pass_over(st, old)
    }

    /// `blockDisconnected`.
    pub fn block_disconnected(&self, block: &BlockInfo<'_>) -> Result<(), WalletError> {
        let mut guard = self.lock();
        let (st, state) = guard.split();
        state.block_disconnected(st, block)
    }

    /// `transactionAddedToMempool`.
    pub fn transaction_added_to_mempool(&self, tx: &Transaction) -> Result<(), WalletError> {
        let mut guard = self.lock();
        let (st, state) = guard.split();
        state.tx_added_to_mempool(st, tx)
    }

    /// `transactionRemovedFromMempool`.
    pub fn transaction_removed_from_mempool(
        &self,
        tx: &Transaction,
        reason: RemovalReason,
    ) -> Result<(), WalletError> {
        let mut guard = self.lock();
        let (st, state) = guard.split();
        state.tx_removed_from_mempool(st, tx, &tx.txid(), reason == RemovalReason::Conflict)
    }

    /// Whether the body of a mempool transaction is needed when it is removed: [`State::touches`].
    pub fn touches(&self, tx: &Transaction) -> bool {
        self.lock().state.touches(tx)
    }

    /// What the node is asked about by name: [`State::watched`].
    pub fn watched(&self) -> Watched {
        self.lock().state.watched()
    }

    /// Those of these transactions for which [`Self::transaction_added_to_mempool`] would do something: they are the wallet's
    /// (`AddToWalletIfInvolvingMe`), or spend what one of its transactions spends, or are the TRUC child of one.
    pub fn concerned(&self, transactions: &[(Txid, Transaction)]) -> Vec<Txid> {
        let guard = self.lock();
        let (st, state) = (&guard.storage, &guard.state);
        transactions
            .iter()
            .filter(|(_, tx)| {
                state.touches(tx)
                    || st.is_mine_tx(tx)
                    || state.is_from_me(tx)
                    || (tx.version == super::TRUC_VERSION
                        && tx
                            .inputs
                            .iter()
                            .any(|input| state.txs.contains_key(&input.prevout.txid)))
            })
            .map(|(txid, _)| *txid)
            .collect()
    }

    /// `BlockUntilSyncedToCurrentChain` (`core:src/wallet/wallet.cpp:1651-1659`). Not with the lock.
    pub fn block_until_synced_to_current_chain(&self) -> Result<(), WalletError> {
        let last = self.lock().state.last_block_hash();
        self.chain.wait_for_notifications_if_tip_changed(&last)?;
        Ok(())
    }

    /// `ShouldResend` (`core:src/wallet/wallet.cpp:2103-2118`).
    pub fn should_resend(&self) -> Result<bool, WalletError> {
        if !self.broadcasts() || !self.chain.is_ready_to_broadcast()? {
            return Ok(false);
        }
        Ok(self.host.time() >= self.lock().state.next_resend)
    }

    /// `SetNextResend`.
    pub fn set_next_resend(&self) {
        let next = default_next_resend(self.host.as_ref());
        self.lock().state.next_resend = next;
    }

    /// `ResubmitWalletTransactions` (`core:src/wallet/wallet.cpp:2147-2180`).
    pub fn resubmit_wallet_transactions(
        &self,
        broadcast: TxBroadcast,
        force: bool,
    ) -> Result<(), WalletError> {
        let mut guard = self.lock();
        let (st, state) = guard.split();
        state.resubmit(st, broadcast, force)
    }

    /// `MaybeResendWalletTxs` of one wallet (`core:src/wallet/wallet.cpp:2184-2191`). Core's scheduler calls it every minute
    /// (`core:src/wallet/load.cpp:167-174`).
    pub fn maybe_resend(&self) -> Result<(), WalletError> {
        if !self.should_resend()? {
            return Ok(());
        }
        self.resubmit_wallet_transactions(TxBroadcast::MempoolAndBroadcastToAll, false)?;
        self.set_next_resend();
        Ok(())
    }
}
