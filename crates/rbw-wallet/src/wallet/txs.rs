//! The transactions of a wallet (`core:src/wallet/wallet.cpp`).

use std::collections::BTreeSet;
use std::fmt;

use rbw_keys::amount::money_range;
use rbw_keys::transaction::OutPoint;
use rbw_keys::{Destination, Script, Transaction, TxOut, Txid, extract_destination};
use rbw_spkm::ScriptPubKeyMan;
use rbw_walletdb::records::Purpose;
use rbw_walletdb::wallet_batch::WalletBatch;
use rbw_walletdb::wallet_tx::BlockHash;

use super::{State, Storage, depth};
use crate::chain::{Chain, ChainError};
use crate::error::WalletError;
use crate::transaction::{SyncTxState, TxState, WalletTx, tx_state_string};

/// `TxUpdate` (`core:src/wallet/wallet.h`), without the notification of the GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TxUpdate {
    Unchanged,
    Changed,
}

impl From<bool> for TxUpdate {
    fn from(changed: bool) -> Self {
        if changed {
            Self::Changed
        } else {
            Self::Unchanged
        }
    }
}

/// `UpdateWalletTxFn` (`core:src/wallet/wallet.h`): changes a transaction that is new or not, and says whether it did.
pub type UpdateTx<'a> = &'a mut dyn FnMut(&mut WalletTx, bool) -> bool;

/// `SpendType` (`core:src/wallet/wallet.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendType {
    /// Nothing spends it.
    Unspent,
    /// A transaction in a block.
    Confirmed,
    /// One in the mempool.
    Mempool,
    /// One in neither.
    NonMempool,
}

/// What of the mempool is the wallet's own affair: by these the node is asked when the mempool is too large for its list
/// to be read each time (`spec/04-chain-sync.md` CS-051). What is not found this way is a payment of somebody else's.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Watched {
    /// The outputs whose spender in the mempool concerns the wallet: its own ones that no block spends, what its
    /// unconfirmed transactions spend, and every output of its unconfirmed TRUC transactions, which can have one child.
    pub outputs: BTreeSet<OutPoint>,
    /// Its transactions that can be in the mempool: those in no block that no block contradicts.
    pub unconfirmed: BTreeSet<Txid>,
}

impl fmt::Debug for Watched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Watched(<redacted>)")
    }
}

/// `RefreshMempoolStatus` (`core:src/wallet/wallet.cpp:152-159`). What a block has settled stays (CS-059).
pub(super) fn refresh_mempool_status(
    tx: &mut WalletTx,
    chain: &dyn Chain,
) -> Result<(), ChainError> {
    if settled(tx) {
        return Ok(());
    }
    if chain.is_in_mempool(&tx.txid())? {
        tx.state = TxState::InMempool;
    } else if tx.in_mempool() {
        tx.state = TxState::Inactive { abandoned: false };
    }
    Ok(())
}

/// A block that the wallet has processed holds the transaction, or one that conflicts with it.
fn settled(tx: &WalletTx) -> bool {
    tx.is_confirmed() || tx.is_block_conflicted()
}

/// A transaction that Core looks up in `mapWallet` and expects to find.
const MISSING: &str = "A transaction of the wallet is not there";

impl State {
    /// `GetWalletTx`.
    pub fn wallet_tx(&self, txid: &Txid) -> Option<&WalletTx> {
        self.txs.get(txid)
    }

    /// The transactions that spend an output.
    pub fn spends(&self, output: &OutPoint) -> &[Txid] {
        self.tx_spends.get(output).map_or(&[], Vec::as_slice)
    }

    /// Whether the mempool's removal of a transaction can change the wallet: it has the transaction, or one that spends the same
    /// output, or the transaction is the TRUC child it noted for one of its own (`truc_child_in_mempool`, which the removal
    /// clears also for a child of somebody else's: `core:src/wallet/wallet.cpp:1550-1566`). `transactionRemovedFromMempool`
    /// does nothing for another.
    pub fn touches(&self, tx: &Transaction) -> bool {
        let txid = tx.txid();
        self.txs.contains_key(&txid)
            || tx.inputs.iter().any(|input| {
                self.tx_spends.contains_key(&input.prevout)
                    || (tx.version == super::TRUC_VERSION
                        && self
                            .txs
                            .get(&input.prevout.txid)
                            .is_some_and(|parent| parent.truc_child_in_mempool == Some(txid)))
            })
    }

    /// See [`Watched`].
    pub fn watched(&self) -> Watched {
        let mut watched = Watched {
            outputs: self
                .txos
                .keys()
                .filter(|output| self.how_spent(output) != SpendType::Confirmed)
                .copied()
                .collect(),
            unconfirmed: BTreeSet::new(),
        };
        for (txid, tx) in &self.txs {
            // A coinbase that left the chain is nowhere, and what it spends is no output.
            if tx.is_confirmed() || tx.is_block_conflicted() || tx.is_coin_base() {
                continue;
            }
            watched.unconfirmed.insert(*txid);
            let tx = tx.tx();
            watched
                .outputs
                .extend(tx.inputs.iter().map(|input| input.prevout));
            if tx.version == super::TRUC_VERSION {
                watched.outputs.extend(
                    (0u32..)
                        .zip(&tx.outputs)
                        .map(|(index, _)| OutPoint { txid: *txid, index }),
                );
            }
        }
        watched
    }

    /// The transactions by their position in the list: `wtxOrdered`.
    pub fn ordered(&self) -> impl DoubleEndedIterator<Item = &WalletTx> {
        self.ordered
            .values()
            .flatten()
            .filter_map(|txid| self.txs.get(txid))
    }

    /// `GetTXOs`: every output that was ever the wallet's.
    pub fn txos(&self) -> impl Iterator<Item = (&OutPoint, &TxOut)> {
        self.txos.iter()
    }

    /// `GetTXO`.
    pub fn txo(&self, output: &OutPoint) -> Option<&TxOut> {
        self.txos.get(output)
    }

    /// `GetConflicts` (`core:src/wallet/wallet.cpp:695-716`).
    pub fn conflicts(&self, txid: &Txid) -> BTreeSet<Txid> {
        let mut result = BTreeSet::new();
        let Some(tx) = self.txs.get(txid) else {
            return result;
        };
        for input in &tx.tx().inputs {
            let spends = self.spends(&input.prevout);
            if spends.len() <= 1 {
                continue;
            }
            result.extend(spends.iter().copied());
        }
        result
    }

    /// `HasWalletSpend` (`core:src/wallet/wallet.cpp:718-728`).
    pub fn has_wallet_spend(&self, tx: &Transaction, txid: &Txid) -> bool {
        (0u32..)
            .zip(&tx.outputs)
            .any(|(index, _)| self.is_spent(&OutPoint { txid: *txid, index }))
    }

    /// `GetMalleatedVariants` (`core:src/wallet/wallet.cpp:735-763`): in the order of their positions. Core asserts that the transaction
    /// itself is among them.
    fn malleated_variants(&self, tx: &WalletTx) -> Vec<Txid> {
        if tx.is_coin_base() {
            return Vec::new();
        }
        let inputs = &tx.tx().inputs;
        if inputs.iter().all(|input| !input.witness.is_empty()) {
            return Vec::new();
        }
        let Some(first) = inputs.first() else {
            return Vec::new();
        };
        let mut variants: Vec<(i64, Txid)> = self
            .spends(&first.prevout)
            .iter()
            .filter_map(|txid| self.txs.get(txid))
            .filter(|other| other.txid() == tx.txid() || tx.is_malleation(other))
            .map(|other| (other.order_pos, other.txid()))
            .collect();
        variants.sort_unstable();
        variants.dedup_by_key(|(position, _)| *position);
        variants.into_iter().map(|(_, txid)| txid).collect()
    }

    /// `SyncMalleatedTxMetadata` (`core:src/wallet/wallet.cpp:765-787`). Core does not look whether it was written.
    fn sync_malleated_tx_metadata(&mut self, batch: &mut WalletBatch<'_>, txid: &Txid) {
        let Some(tx) = self.txs.get(txid) else {
            return;
        };
        let variants = self.malleated_variants(tx);
        let Some((oldest, rest)) = variants.split_first() else {
            return;
        };
        if rest.is_empty() {
            return;
        }
        let Some(from) = self.txs.get(oldest).map(|tx| tx.stored().clone()) else {
            return;
        };
        for txid in rest {
            let Some(to) = self.txs.get_mut(txid) else {
                continue;
            };
            to.from.clone_from(&from.from);
            to.message.clone_from(&from.message);
            to.comment.clone_from(&from.comment);
            to.comment_to.clone_from(&from.comment_to);
            to.replaces = from.replaces;
            to.replaced_by = from.replaced_by;
            to.messages.clone_from(&from.messages);
            to.payment_requests.clone_from(&from.payment_requests);
            to.time_smart = from.time_smart;
            let _ = batch.write_tx_metadata(to);
        }
    }

    /// `IsSpent` (`core:src/wallet/wallet.cpp:793-808`): a transaction that is in no conflict and not abandoned spends it.
    pub fn is_spent(&self, output: &OutPoint) -> bool {
        self.spends(output)
            .iter()
            .filter_map(|txid| self.txs.get(txid))
            .any(|tx| {
                !tx.is_abandoned() && !tx.is_block_conflicted() && !tx.is_mempool_conflicted()
            })
    }

    /// `HowSpent` (`core:src/wallet/wallet.cpp:810-831`).
    pub fn how_spent(&self, output: &OutPoint) -> SpendType {
        let mut how = SpendType::Unspent;
        for tx in self
            .spends(output)
            .iter()
            .filter_map(|txid| self.txs.get(txid))
        {
            if tx.is_confirmed() {
                return SpendType::Confirmed;
            }
            if tx.in_mempool() {
                how = SpendType::Mempool;
            } else if !tx.is_abandoned()
                && !tx.is_block_conflicted()
                && !tx.is_mempool_conflicted()
                && how == SpendType::Unspent
            {
                how = SpendType::NonMempool;
            }
        }
        how
    }

    /// `AddToSpends` (`core:src/wallet/wallet.cpp:833-848`): and the coin is not locked any more.
    fn add_to_spends(&mut self, st: &Storage, txid: &Txid) -> Result<(), WalletError> {
        let Some(tx) = self.txs.get(txid) else {
            return Ok(());
        };
        if tx.is_coin_base() {
            return Ok(());
        }
        let prevouts: Vec<OutPoint> = tx.tx().inputs.iter().map(|input| input.prevout).collect();
        for prevout in prevouts {
            self.tx_spends.entry(prevout).or_default().push(*txid);
            let _ = self.unlock_coin(st, &prevout)?;
        }
        Ok(())
    }

    /// `IncOrderPosNext` (`core:src/wallet/wallet.cpp:982-992`).
    pub(super) fn inc_order_pos_next(&mut self, batch: &mut WalletBatch<'_>) -> i64 {
        let position = self.order_pos_next;
        self.order_pos_next = position.saturating_add(1);
        let _ = batch.write_order_pos_next(self.order_pos_next);
        position
    }

    /// `MarkDirty` (`core:src/wallet/wallet.cpp:994-1001`).
    pub fn mark_dirty(&self) {
        for tx in self.txs.values() {
            tx.mark_dirty();
        }
    }

    /// `MarkReplaced` (`core:src/wallet/wallet.cpp:1003-1044`). Where Core asserts that the transaction is there and not replaced yet, ours is an
    /// error.
    pub fn mark_replaced(
        &mut self,
        st: &Storage,
        original: &Txid,
        replacement: &Txid,
    ) -> Result<bool, WalletError> {
        let tx = self
            .txs
            .get_mut(original)
            .ok_or(WalletError::Internal(MISSING))?;
        if tx.replaced_by.is_some() {
            return Err(WalletError::internal("The transaction is replaced already"));
        }
        tx.replaced_by = Some(*replacement);
        refresh_mempool_status(tx, st.chain.as_ref())?;
        let mut batch = st.batch()?;
        let mut success = true;
        if batch.write_tx_metadata(tx).is_err() {
            st.wallet_log(format!("MarkReplaced: Updating batch tx {original} failed"));
            success = false;
        }
        let variants = self
            .txs
            .get(original)
            .map(|tx| self.malleated_variants(tx))
            .unwrap_or_default();
        for txid in variants.iter().filter(|txid| *txid != original) {
            let Some(variant) = self.txs.get_mut(txid) else {
                continue;
            };
            variant.replaced_by = Some(*replacement);
            if batch.write_tx_metadata(variant).is_err() {
                st.wallet_log(format!("MarkReplaced: Updating variant tx {txid} failed"));
                success = false;
            }
        }
        Ok(success)
    }

    /// Stores the messages of the payment requests that a transaction paid, in the place of those it has. Core only does that when it
    /// commits the transaction (`core:src/wallet/wallet.cpp:2357-2378`). Its variants have the same, as with everything that is stored
    /// with it.
    pub fn set_messages(
        &mut self,
        st: &Storage,
        txid: &Txid,
        messages: &[Vec<u8>],
    ) -> Result<bool, WalletError> {
        let tx = self.txs.get(txid).ok_or(WalletError::Internal(MISSING))?;
        let mut all: BTreeSet<Txid> = self.malleated_variants(tx).into_iter().collect();
        all.insert(*txid);
        let written = st.run_within_txn(|batch| {
            for tx in all.iter().filter_map(|txid| self.txs.get(txid)) {
                let mut stored = tx.stored().clone();
                stored.messages = messages.to_vec();
                if batch.write_tx_metadata(&stored).is_err() {
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        if written {
            for txid in &all {
                if let Some(tx) = self.txs.get_mut(txid) {
                    tx.messages = messages.to_vec();
                }
            }
        }
        Ok(written)
    }

    /// `SetSpentKeyState` (`core:src/wallet/wallet.cpp:1046-1063`), for a coin that is spent. Core reads the output without looking whether it
    /// is there.
    fn set_spent_key_state(
        &mut self,
        st: &Storage,
        batch: &mut WalletBatch<'_>,
        output: &OutPoint,
        destinations: &mut BTreeSet<Destination>,
    ) {
        let Some(out) = self
            .txs
            .get(&output.txid)
            .and_then(|tx| tx.tx().outputs.get(usize::try_from(output.index).ok()?))
        else {
            return;
        };
        let (known, destination) = extract_destination(&out.script_pub_key);
        if known
            && st.is_mine_destination(&destination)
            && !self.is_address_previously_spent(&destination)
        {
            destinations.insert(destination.clone());
            let _ = self.set_address_previously_spent(st, batch, &destination, true);
        }
    }

    /// `IsSpentKey` (`core:src/wallet/wallet.cpp:1065-1076`).
    pub fn is_spent_key(&self, script: &Script) -> bool {
        let (known, destination) = extract_destination(script);
        known && self.is_address_previously_spent(&destination)
    }

    /// `MarkDestinationsDirty` (`core:src/wallet/wallet.cpp:2667-2679`).
    fn mark_destinations_dirty(&self, destinations: &BTreeSet<Destination>) {
        if destinations.is_empty() {
            return;
        }
        for tx in self.txs.values() {
            if tx.is_cache_empty.get() {
                continue;
            }
            if tx.tx().outputs.iter().any(|out| {
                let (known, destination) = extract_destination(&out.script_pub_key);
                known && destinations.contains(&destination)
            }) {
                tx.mark_dirty();
            }
        }
    }

    /// `AddToWallet` (`core:src/wallet/wallet.cpp:1078-1201`): whether it was written.
    pub fn add_to_wallet(
        &mut self,
        st: &Storage,
        tx: &Transaction,
        state: TxState,
        update: Option<UpdateTx<'_>>,
        rescanning_old_block: bool,
    ) -> Result<bool, WalletError> {
        let mut batch = st.batch()?;
        let txid = tx.txid();

        if st.is_flag_set(rbw_walletdb::flags::WalletFlags::AVOID_REUSE) {
            let mut destinations = BTreeSet::new();
            for input in &tx.inputs {
                self.set_spent_key_state(st, &mut batch, &input.prevout, &mut destinations);
            }
            self.mark_destinations_dirty(&destinations);
        }

        let inserted = !self.txs.contains_key(&txid);
        let mut updated = {
            let wtx = self
                .txs
                .entry(txid)
                .or_insert_with(|| WalletTx::new(tx.clone(), state));
            update.is_some_and(|update| update(wtx, inserted))
        };
        if inserted {
            let position = self.inc_order_pos_next(&mut batch);
            // The time is 32 bits of Core's (`nTimeReceived`).
            let now = u32::try_from(st.host.time()).unwrap_or(u32::MAX);
            if let Some(wtx) = self.txs.get_mut(&txid) {
                wtx.time_received = now;
                wtx.order_pos = position;
            }
            self.ordered.entry(position).or_default().push(txid);
            let time_smart = self.compute_time_smart(st, &txid, rescanning_old_block)?;
            if let Some(wtx) = self.txs.get_mut(&txid) {
                wtx.time_smart = time_smart;
            }
            self.add_to_spends(st, &txid)?;
            self.sync_malleated_tx_metadata(&mut batch, &txid);
            if let Some(wtx) = self.txs.get(&txid) {
                st.maybe_update_birth_time(wtx.tx_time());
                if batch.write_full_tx(wtx).is_err() {
                    return Ok(false);
                }
            }
        } else if let Some(wtx) = self.txs.get_mut(&txid) {
            match wtx.update(tx, state, &mut batch, updated) {
                Ok(changed) => updated |= changed,
                Err(WalletError::Exception(what)) => {
                    st.wallet_log(format!("Error: Unable to write tx update, {what}"));
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        }

        // An inactive coinbase and what spends it are abandoned.
        if self
            .txs
            .get(&txid)
            .is_some_and(|wtx| wtx.is_coin_base() && wtx.is_inactive())
        {
            let mut todo = vec![txid];
            while let Some(now) = todo.pop() {
                let Some(descendant) = self.txs.get_mut(&now) else {
                    continue;
                };
                descendant.state = TxState::Inactive { abandoned: true };
                descendant.mark_dirty();
                let _ = batch.write_tx_metadata(descendant);
                let descendant = descendant.tx().clone();
                self.mark_inputs_dirty(&descendant);
                for (index, _) in (0u32..).zip(&descendant.outputs) {
                    todo.extend_from_slice(self.spends(&OutPoint { txid: now, index }));
                }
            }
        }

        let status = match (inserted, updated) {
            (true, true) => "new, update",
            (true, false) => "new",
            (false, true) => "update",
            (false, false) => "no-change",
        };
        st.wallet_log(format!(
            "AddToWallet {txid} {status} {}",
            tx_state_string(state)
        ));

        if let Some(wtx) = self.txs.get(&txid) {
            wtx.mark_dirty();
        }
        self.refresh_txos_from_tx(st, &txid);
        self.notify_command(st, &txid);
        Ok(true)
    }

    /// `-walletnotify` (`core:src/wallet/wallet.cpp:1173-1199`).
    fn notify_command(&self, st: &Storage, txid: &Txid) {
        if !st.args.notify_tx_changed {
            return;
        }
        let Some(wtx) = self.txs.get(txid) else {
            return;
        };
        st.host.wallet_notify(
            txid,
            match wtx.state {
                TxState::Confirmed { block, height, .. } => Some((block, height)),
                _ => None,
            },
        );
    }

    /// `LoadToWallet` (`core:src/wallet/wallet.cpp:1203-1233`), of a transaction whose state [`crate::transaction::update_stored_state`] brought
    /// up to date. False when it is there already.
    pub fn load_to_wallet(&mut self, st: &Storage, tx: WalletTx) -> Result<bool, WalletError> {
        let txid = tx.txid();
        if self.txs.contains_key(&txid) {
            return Ok(false);
        }
        let position = tx.order_pos;
        let time = tx.tx_time();
        let parents: Vec<Txid> = tx
            .tx()
            .inputs
            .iter()
            .map(|input| input.prevout.txid)
            .collect();
        self.txs.insert(txid, tx);
        self.ordered.entry(position).or_default().push(txid);
        self.add_to_spends(st, &txid)?;
        for parent in parents {
            if let Some(TxState::BlockConflicted { block, height }) =
                self.txs.get(&parent).map(|tx| tx.state)
            {
                self.mark_conflicted(st, block, height, &txid)?;
            }
        }
        st.maybe_update_birth_time(time);
        self.refresh_txos_from_tx(st, &txid);
        Ok(true)
    }

    /// `AddToWalletIfInvolvingMe` (`core:src/wallet/wallet.cpp:1235-1298`).
    pub(super) fn add_to_wallet_if_involving_me(
        &mut self,
        st: &Storage,
        tx: &Transaction,
        txid: &Txid,
        state: SyncTxState,
        rescanning_old_block: bool,
    ) -> Result<bool, WalletError> {
        if let SyncTxState::Confirmed { block, height, .. } = state {
            for input in &tx.inputs {
                let spends = self.spends(&input.prevout).to_vec();
                for spend in spends.iter().filter(|spend| *spend != txid) {
                    st.wallet_log(format!(
                        "Transaction {txid} (in block {block}) conflicts with wallet transaction {spend} (both spend {}:{})",
                        input.prevout.txid, input.prevout.index
                    ));
                    self.mark_conflicted(st, block, height, spend)?;
                }
            }
        }

        if !self.txs.contains_key(txid) && !st.is_mine_tx(tx) && !self.is_from_me(tx) {
            return Ok(false);
        }
        for out in &tx.outputs {
            for manager in self.script_pub_key_mans(st, &out.script_pub_key) {
                for destination in manager.mark_unused_addresses(st, &out.script_pub_key)? {
                    let internal = match destination.internal {
                        Some(internal) => Some(internal),
                        None => self.is_internal_script_pub_key_man(&manager.get_id()),
                    };
                    // Not a receiving address, or it cannot be said.
                    if internal != Some(false) {
                        continue;
                    }
                    if self
                        .find_address_book_entry(&destination.destination, false)
                        .is_none()
                    {
                        let _ = self.set_address_book(
                            st,
                            &destination.destination,
                            b"",
                            Some(Purpose::Receive),
                        )?;
                    }
                }
            }
        }
        if !self.add_to_wallet(st, tx, state.into(), None, rescanning_old_block)? {
            return Err(WalletError::Exception(
                "DB error adding transaction to wallet, write failed".to_owned(),
            ));
        }
        Ok(true)
    }

    /// `TransactionCanBeAbandoned` (`core:src/wallet/wallet.cpp:1300-1305`).
    pub fn transaction_can_be_abandoned(&self, txid: &Txid) -> bool {
        self.txs
            .get(txid)
            .is_some_and(|tx| !tx.is_abandoned() && self.depth(tx) == 0 && !tx.in_mempool())
    }

    /// `UpdateTrucSiblingConflicts` (`core:src/wallet/wallet.cpp:1307-1322`).
    fn update_truc_sibling_conflicts(
        &mut self,
        parent: &Txid,
        child: &Txid,
        add: bool,
    ) -> Result<(), WalletError> {
        let outputs = self.txs.get(parent).map_or(0, |tx| tx.tx().outputs.len());
        for (index, _) in (0u32..).zip(0..outputs) {
            let siblings = self
                .spends(&OutPoint {
                    txid: *parent,
                    index,
                })
                .to_vec();
            for sibling in siblings.iter().filter(|sibling| *sibling != child) {
                self.recursive_update_tx_state(None, sibling, &mut |tx| {
                    TxUpdate::from(if add {
                        tx.mempool_conflicts.insert(*child)
                    } else {
                        tx.mempool_conflicts.remove(child)
                    })
                })?;
            }
        }
        Ok(())
    }

    /// `MarkInputsDirty` (`core:src/wallet/wallet.cpp:1324-1332`).
    pub(super) fn mark_inputs_dirty(&self, tx: &Transaction) {
        for input in &tx.inputs {
            if let Some(tx) = self.txs.get(&input.prevout.txid) {
                tx.mark_dirty();
            }
        }
    }

    /// `AbandonTransaction` (`core:src/wallet/wallet.cpp:1334-1370`). False when it is in a block, in conflict or in the mempool. Core asserts that it
    /// is there, and that nothing that spends it is in a block or the mempool.
    pub fn abandon_transaction(&mut self, st: &Storage, txid: &Txid) -> Result<bool, WalletError> {
        let tx = self.txs.get(txid).ok_or(WalletError::Internal(MISSING))?;
        if self.depth(tx) != 0 || tx.in_mempool() {
            return Ok(false);
        }
        let mut impossible = false;
        let mut batch = st.batch()?;
        self.recursive_update_tx_state(Some(&mut batch), txid, &mut |tx| {
            if tx.is_confirmed() || tx.in_mempool() {
                impossible = true;
                return TxUpdate::Unchanged;
            }
            if tx.is_block_conflicted() || tx.is_abandoned() {
                return TxUpdate::Unchanged;
            }
            tx.state = TxState::Inactive { abandoned: true };
            TxUpdate::Changed
        })?;
        if impossible {
            return Err(WalletError::internal(
                "A transaction that spends an abandoned one is in a block or the mempool",
            ));
        }
        Ok(true)
    }

    /// `MarkConflicted` (`core:src/wallet/wallet.cpp:1372-1400`).
    pub(super) fn mark_conflicted(
        &mut self,
        st: &Storage,
        block: BlockHash,
        height: i32,
        txid: &Txid,
    ) -> Result<(), WalletError> {
        let last_height = self.last_block_processed_height;
        if last_height < 0 || height < 0 {
            return Ok(());
        }
        let confirms = last_height
            .saturating_sub(height)
            .saturating_add(1)
            .saturating_neg();
        if confirms >= 0 {
            return Ok(());
        }
        let mut batch = st.batch()?;
        self.recursive_update_tx_state(Some(&mut batch), txid, &mut |tx| {
            let deeper = confirms < depth(tx, last_height);
            if deeper {
                tx.state = TxState::BlockConflicted { block, height };
            }
            TxUpdate::from(deeper)
        })
    }

    /// `RecursiveUpdateTxState` (`core:src/wallet/wallet.cpp:1402-1444`). Core asserts that each transaction is there.
    pub(super) fn recursive_update_tx_state(
        &mut self,
        mut batch: Option<&mut WalletBatch<'_>>,
        txid: &Txid,
        update: &mut dyn FnMut(&mut WalletTx) -> TxUpdate,
    ) -> Result<(), WalletError> {
        let mut todo = BTreeSet::from([*txid]);
        let mut done = BTreeSet::new();
        while let Some(now) = todo.pop_first() {
            done.insert(now);
            let tx = self
                .txs
                .get_mut(&now)
                .ok_or(WalletError::Internal(MISSING))?;
            if update(tx) == TxUpdate::Unchanged {
                continue;
            }
            tx.mark_dirty();
            if let Some(batch) = batch.as_deref_mut() {
                let _ = batch.write_tx_metadata(tx);
            }
            let Some(tx) = self.txs.get(&now) else {
                continue;
            };
            for (index, _) in (0u32..).zip(&tx.tx().outputs) {
                for spend in self.spends(&OutPoint { txid: now, index }) {
                    if !done.contains(spend) {
                        todo.insert(*spend);
                    }
                }
            }
            self.mark_inputs_dirty(tx.tx());
        }
        Ok(())
    }

    /// `SyncTransaction` (`core:src/wallet/wallet.cpp:1446-1456`).
    pub(super) fn sync_transaction(
        &mut self,
        st: &Storage,
        tx: &Transaction,
        txid: &Txid,
        state: SyncTxState,
        rescanning_old_block: bool,
    ) -> Result<bool, WalletError> {
        if !self.add_to_wallet_if_involving_me(st, tx, txid, state, rescanning_old_block)? {
            return Ok(false);
        }
        self.mark_inputs_dirty(tx);
        Ok(true)
    }

    /// `transactionAddedToMempool` (`core:src/wallet/wallet.cpp:1458-1499`), but nothing when a block has settled that the
    /// transaction is in no mempool: it holds it, or one of the wallet that spends the same coin (CS-059). Core's
    /// mempool has no such transaction. The node's can have one: it is cleaned of what the blocks have only once the node
    /// has caught up, and with `blocks_only` never (`rbitcoin:crates/rbitcoin-net/src/tx_relay.rs:6413-6425`).
    pub(super) fn tx_added_to_mempool(
        &mut self,
        st: &Storage,
        tx: &Transaction,
    ) -> Result<(), WalletError> {
        let txid = tx.txid();
        let spent_by = |spend: &Txid| self.txs.get(spend).is_some_and(WalletTx::is_confirmed);
        if self.txs.get(&txid).is_some_and(settled)
            || tx
                .inputs
                .iter()
                .any(|input| self.spends(&input.prevout).iter().any(spent_by))
        {
            return Ok(());
        }
        self.sync_transaction(st, tx, &txid, SyncTxState::InMempool, false)?;
        if let Some(wtx) = self.txs.get_mut(&txid) {
            refresh_mempool_status(wtx, st.chain.as_ref())?;
        }
        for input in &tx.inputs {
            let spends = self.spends(&input.prevout).to_vec();
            for spend in spends.iter().filter(|spend| **spend != txid) {
                self.recursive_update_tx_state(None, spend, &mut |wtx| {
                    TxUpdate::from(wtx.mempool_conflicts.insert(txid))
                })?;
            }
        }
        if tx.version == super::TRUC_VERSION {
            for input in &tx.inputs {
                let parent = input.prevout.txid;
                let Some(wtx) = self.txs.get_mut(&parent) else {
                    continue;
                };
                if wtx.is_unconfirmed() {
                    wtx.truc_child_in_mempool = Some(txid);
                    self.update_truc_sibling_conflicts(&parent, &txid, true)?;
                }
            }
        }
        Ok(())
    }

    /// `transactionRemovedFromMempool` (`core:src/wallet/wallet.cpp:1501-1568`).
    pub(super) fn tx_removed_from_mempool(
        &mut self,
        st: &Storage,
        tx: &Transaction,
        txid: &Txid,
        conflict: bool,
    ) -> Result<(), WalletError> {
        if let Some(wtx) = self.txs.get_mut(txid) {
            refresh_mempool_status(wtx, st.chain.as_ref())?;
        }
        if conflict {
            let inactive = SyncTxState::Inactive { abandoned: false };
            self.sync_transaction(st, tx, txid, inactive, false)?;
        }
        for input in &tx.inputs {
            let spends = self.spends(&input.prevout).to_vec();
            for spend in &spends {
                self.recursive_update_tx_state(None, spend, &mut |wtx| {
                    TxUpdate::from(wtx.mempool_conflicts.remove(txid))
                })?;
            }
        }
        if tx.version == super::TRUC_VERSION {
            for input in &tx.inputs {
                let parent = input.prevout.txid;
                let Some(wtx) = self.txs.get_mut(&parent) else {
                    continue;
                };
                if wtx.truc_child_in_mempool == Some(*txid) {
                    wtx.truc_child_in_mempool = None;
                    self.update_truc_sibling_conflicts(&parent, txid, false)?;
                }
            }
        }
        Ok(())
    }

    /// `GetDebit(CTxIn)` (`core:src/wallet/wallet.cpp:1663-1671`).
    pub fn debit_of(&self, output: &OutPoint) -> i64 {
        self.txos.get(output).map_or(0, |out| out.value)
    }

    /// `GetDebit(CTransaction)` (`core:src/wallet/wallet.cpp:1734-1744`).
    pub fn debit(&self, tx: &Transaction) -> Result<i64, WalletError> {
        let mut debit: i64 = 0;
        for input in &tx.inputs {
            debit = debit.saturating_add(self.debit_of(&input.prevout));
            if !money_range(debit) {
                return Err(WalletError::Exception(
                    "GetDebit: value out of range".to_owned(),
                ));
            }
        }
        Ok(debit)
    }

    /// `IsFromMe` (`core:src/wallet/wallet.cpp:1725-1732`).
    pub fn is_from_me(&self, tx: &Transaction) -> bool {
        tx.inputs
            .iter()
            .any(|input| self.txos.contains_key(&input.prevout))
    }

    /// An output of a transaction of the wallet, whose ever it is.
    pub fn output(&self, output: &OutPoint) -> Option<&TxOut> {
        let index = usize::try_from(output.index).ok()?;
        self.txs.get(&output.txid)?.tx().outputs.get(index)
    }

    /// `IsMine(COutPoint)` (`core:src/wallet/wallet.cpp:1712-1723`).
    pub fn is_mine_output(&self, st: &Storage, output: &OutPoint) -> bool {
        self.output(output)
            .is_some_and(|out| st.is_mine(&out.script_pub_key))
    }

    /// `RefreshTXOsFromTx` (`core:src/wallet/wallet.cpp:4634-4646`).
    pub(super) fn refresh_txos_from_tx(&mut self, st: &Storage, txid: &Txid) {
        let Some(tx) = self.txs.get(txid) else {
            return;
        };
        for (index, out) in (0u32..).zip(&tx.tx().outputs) {
            if st.is_mine(&out.script_pub_key) {
                self.txos
                    .entry(OutPoint { txid: *txid, index })
                    .or_insert_with(|| out.clone());
            }
        }
    }

    /// `RefreshAllTXOs`.
    pub fn refresh_all_txos(&mut self, st: &Storage) {
        let all: Vec<Txid> = self.txs.keys().copied().collect();
        for txid in &all {
            self.refresh_txos_from_tx(st, txid);
        }
    }

    /// `ComputeTimeSmart` (`core:src/wallet/wallet.cpp:2851-2900`).
    fn compute_time_smart(
        &self,
        st: &Storage,
        txid: &Txid,
        rescanning_old_block: bool,
    ) -> Result<u32, WalletError> {
        let tx = self.txs.get(txid).ok_or(WalletError::Internal(MISSING))?;
        let received = tx.time_received;
        let (TxState::Confirmed { block, .. } | TxState::BlockConflicted { block, .. }) = tx.state
        else {
            return Ok(received);
        };
        let Some(found) = st.chain.find_block(&block)? else {
            st.wallet_log(format!(
                "ComputeTimeSmart: found {txid} in block {block} not in index"
            ));
            return Ok(received);
        };
        let seconds = |time: i64| u32::try_from(time.max(0)).unwrap_or(u32::MAX);
        if rescanning_old_block {
            return Ok(seconds(found.max_time));
        }
        let mut latest_now = i64::from(received);
        let mut latest_entry = 0;
        let tolerated = latest_now.saturating_add(300);
        for other in self.ordered().rev() {
            if other.txid() == *txid {
                continue;
            }
            let time = other.tx_time();
            if time <= tolerated {
                latest_entry = time;
                latest_now = latest_now.max(time);
                break;
            }
        }
        Ok(seconds(latest_entry.max(found.time.min(latest_now))))
    }

    /// `RemoveTxs` (`core:src/wallet/wallet.cpp:2458-2517`). The inner error is Core's text.
    pub fn remove_txs(
        &mut self,
        st: &Storage,
        txids: &[Txid],
    ) -> Result<Result<(), String>, WalletError> {
        let mut text = None;
        let committed = st.run_within_txn(|batch| {
            for txid in txids {
                if !self.txs.contains_key(txid) {
                    text = Some(format!("Transaction {txid} does not belong to this wallet"));
                    return Ok(false);
                }
                if batch.erase_tx(txid).is_err() {
                    text = Some(format!("Failure removing transaction: {txid}"));
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        if let Some(text) = text {
            return Ok(Err(text));
        }
        if !committed {
            return Ok(Err(
                "Error starting/committing db txn for wallet transactions removal process"
                    .to_owned(),
            ));
        }
        for txid in txids {
            let Some(tx) = self.txs.remove(txid) else {
                continue;
            };
            if let Some(at) = self.ordered.get_mut(&tx.order_pos) {
                at.retain(|other| other != txid);
                if at.is_empty() {
                    self.ordered.remove(&tx.order_pos);
                }
            }
            for input in &tx.tx().inputs {
                if let Some(spends) = self.tx_spends.get_mut(&input.prevout) {
                    if let Some(at) = spends.iter().position(|other| other == txid) {
                        spends.remove(at);
                    }
                    if spends.is_empty() {
                        self.tx_spends.remove(&input.prevout);
                    }
                }
            }
            for (index, _) in (0u32..).zip(&tx.tx().outputs) {
                self.txos.remove(&OutPoint { txid: *txid, index });
            }
        }
        self.mark_dirty();
        Ok(Ok(()))
    }
}
