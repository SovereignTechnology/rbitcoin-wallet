//! `core:src/wallet/rpc/transactions.cpp`.

use std::collections::BTreeMap;

use rbw_json::Value;
use rbw_keys::destination::is_valid_destination;
use rbw_keys::transaction::encode_hex_tx;
use rbw_keys::{Destination, TxOut, Txid, extract_destination, key_io};
use rbw_rpc_model::{RpcErrorCode, value_from_amount};
use rbw_rpc_util::{parse_hash, put, tx_to_value};
use rbw_walletdb::wallet_tx::{BlockHash, TxState};

use super::util::{
    append_last_processed_block, ensure_unlocked, flag, label_from_value, number, push,
    push_parent_descriptors, strings,
};
use super::{Fail, Outcome, Request, error};
use crate::chain::RbfState;
use crate::error::WalletError;
use crate::receive::{OutputEntry, value_out};
use crate::transaction::WalletTx;
use crate::wallet::scan::{Access, RescanReserver, ScanStatus, scan_for_wallet_transactions};
use crate::wallet::{State, Storage};

fn invalid(text: &str) -> Fail {
    error(RpcErrorCode::InvalidParameter, text)
}

fn not_found(text: &str) -> Fail {
    error(RpcErrorCode::InvalidAddressOrKey, text)
}

fn txid(value: &Value) -> Result<Txid, Fail> {
    Ok(Txid(parse_hash(value, "txid")?))
}

fn hashes<T: ToString>(items: impl IntoIterator<Item = T>) -> Value {
    strings(items.into_iter().map(|hash| hash.to_string()))
}

/// `WalletTxToJSON` (`core:src/wallet/rpc/transactions.cpp:20-75`).
fn wallet_tx_to_json(
    request: &Request<'_>,
    st: &Storage,
    state: &State,
    tx: &WalletTx,
    entry: &mut Value,
) -> Result<(), Fail> {
    let confirmations = state.depth(tx);
    put(entry, "confirmations", Value::int(confirmations.into()));
    if tx.is_coin_base() {
        put(entry, "generated", Value::bool(true));
    }
    if let TxState::Confirmed {
        block,
        height,
        position,
    } = tx.state
    {
        put(entry, "blockhash", Value::str(block.to_string()));
        put(entry, "blockheight", Value::int(height.into()));
        put(entry, "blockindex", Value::int(position.into()));
        let found = st.chain.find_block(&block)?.ok_or(WalletError::Internal(
            "The block of a transaction is not known",
        ))?;
        put(entry, "blocktime", Value::int(found.time));
    } else {
        let trusted = state.cached_tx_is_trusted(st, tx);
        put(entry, "trusted", Value::bool(trusted));
    }
    put(entry, "txid", Value::str(tx.txid().to_string()));
    put(entry, "wtxid", Value::str(tx.wtxid().to_string()));
    let mut variants = tx.variants();
    variants.remove(&tx.wtxid());
    put(entry, "alternate_wtxids", hashes(variants.into_keys()));
    // `GetTxConflicts`
    let mut conflicts = state.conflicts(&tx.txid());
    conflicts.remove(&tx.txid());
    put(entry, "walletconflicts", hashes(conflicts));
    put(entry, "mempoolconflicts", hashes(&tx.mempool_conflicts));
    put(entry, "time", Value::int(tx.tx_time()));
    put(entry, "timereceived", Value::uint(tx.time_received.into()));
    if request.process.deprecated("bip125") {
        let mut status = "no";
        if confirmations <= 0 {
            status = match st.chain.is_rbf_opt_in(tx.tx())? {
                RbfState::Unknown => "unknown",
                RbfState::ReplaceableBip125 => "yes",
                RbfState::Final => "no",
            };
        }
        put(entry, "bip125-replaceable", Value::str(status));
    }
    if let Some(comment) = &tx.comment {
        put(entry, "comment", Value::str(comment.clone()));
    }
    if let Some(to) = &tx.comment_to {
        put(entry, "to", Value::str(to.clone()));
    }
    if let Some(replaces) = &tx.replaces {
        put(entry, "replaces_txid", Value::str(replaces.to_string()));
    }
    if let Some(replaced_by) = &tx.replaced_by {
        put(
            entry,
            "replaced_by_txid",
            Value::str(replaced_by.to_string()),
        );
    }
    Ok(())
}

/// `tallyitem` (`core:src/wallet/rpc/transactions.cpp:77-83`).
struct Tally {
    amount: i64,
    confirmations: i32,
    txids: Vec<Txid>,
}

impl Default for Tally {
    fn default() -> Self {
        Self {
            amount: 0,
            confirmations: i32::MAX,
            txids: Vec::new(),
        }
    }
}

impl Tally {
    fn add(&mut self, amount: i64, confirmations: i32) -> Result<(), WalletError> {
        self.amount = self
            .amount
            .checked_add(amount)
            .ok_or(WalletError::Internal("A sum of amounts is too large"))?;
        self.confirmations = self.confirmations.min(confirmations);
        Ok(())
    }

    fn put_amount(&self, entry: &mut Value) {
        put(entry, "amount", value_from_amount(self.amount));
        let confirmations = match self.confirmations {
            i32::MAX => 0,
            confirmations => confirmations,
        };
        put(entry, "confirmations", Value::int(confirmations.into()));
    }
}

/// `ListReceived` (`core:src/wallet/rpc/transactions.cpp:85-203`).
fn list_received(
    request: &Request<'_>,
    st: &Storage,
    state: &State,
    by_label: bool,
    include_immature_coinbase: bool,
) -> Outcome {
    let min_depth = number::<i32>(request.param(0), 1)?;
    let include_empty = flag(request.param(1), false)?;
    let mut only = None;
    if !by_label && !request.param(3).is_null() {
        let given = request.param(3).get_str_bytes()?;
        if !given.is_empty() {
            only = Some(key_io::decode_destination(given, st.params).map_err(|_| {
                error(
                    RpcErrorCode::WalletError,
                    "address_filter parameter was invalid",
                )
            })?);
        }
    }

    let mut tallies: BTreeMap<Destination, Tally> = BTreeMap::new();
    for (txid, tx) in &state.txs {
        let depth = state.depth(tx);
        if depth < min_depth
            || (tx.is_coin_base() && depth < 1)
            || (state.is_immature_coin_base(tx) && !include_immature_coinbase)
        {
            continue;
        }
        for out in &tx.tx().outputs {
            let (true, address) = extract_destination(&out.script_pub_key) else {
                continue;
            };
            if only.as_ref().is_some_and(|only| *only != address)
                || !st.is_mine_destination(&address)
            {
                continue;
            }
            let tally = tallies.entry(address).or_default();
            tally.add(out.value, depth)?;
            tally.txids.push(*txid);
        }
    }

    let mut result = Value::array();
    let mut labels: BTreeMap<Vec<u8>, Tally> = BTreeMap::new();
    let entries: Vec<_> = match &only {
        Some(only) => state.address_book.get_key_value(only).into_iter().collect(),
        None => state.address_book.iter().collect(),
    };
    let nothing = Tally::default();
    for (address, entry) in entries {
        if entry.is_change() {
            continue;
        }
        let tally = match tallies.get(address) {
            Some(tally) => tally,
            None if include_empty && st.is_mine_destination(address) => &nothing,
            None => continue,
        };
        if by_label {
            labels
                .entry(entry.label().to_vec())
                .or_default()
                .add(tally.amount, tally.confirmations)?;
            continue;
        }
        let mut object = Value::object();
        put(&mut object, "address", Value::str(st.encode(address)));
        tally.put_amount(&mut object);
        put(&mut object, "label", Value::str(entry.label()));
        put(&mut object, "txids", hashes(&tally.txids));
        push(&mut result, object);
    }
    for (label, tally) in labels {
        let mut object = Value::object();
        tally.put_amount(&mut object);
        put(&mut object, "label", Value::str(label));
        push(&mut result, object);
    }
    Ok(result)
}

/// `listreceivedbyaddress` (`core:src/wallet/rpc/transactions.cpp:205-254`).
pub(super) fn list_received_by_address(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let include_immature_coinbase = flag(request.param(4), false)?;
    let guard = wallet.lock();
    list_received(
        request,
        &guard.storage,
        &guard.state,
        false,
        include_immature_coinbase,
    )
}

/// `listreceivedbylabel` (`core:src/wallet/rpc/transactions.cpp:258-299`).
pub(super) fn list_received_by_label(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let include_immature_coinbase = flag(request.param(3), false)?;
    let guard = wallet.lock();
    list_received(
        request,
        &guard.storage,
        &guard.state,
        true,
        include_immature_coinbase,
    )
}

/// What `ListTransactions` is asked for.
struct Listing<'a> {
    request: &'a Request<'a>,
    st: &'a Storage,
    state: &'a State,
    /// `fLong`
    long: bool,
    label: Option<&'a [u8]>,
    include_change: bool,
}

impl Listing<'_> {
    /// `MaybePushAddress` (`core:src/wallet/rpc/transactions.cpp:303-308`).
    fn push_address(&self, output: &OutputEntry, entry: &mut Value) {
        if is_valid_destination(&output.destination) {
            let address = self.st.encode(&output.destination);
            put(entry, "address", Value::str(address));
        }
    }

    /// `ListTransactions` (`core:src/wallet/rpc/transactions.cpp:321-393`).
    fn add(&self, tx: &WalletTx, min_depth: i32, out: &mut Vec<Value>) -> Result<(), Fail> {
        let (st, state) = (self.st, self.state);
        let amounts = state.cached_tx_amounts(st, tx, self.include_change)?;
        let abandoned = Value::bool(tx.is_abandoned());
        if self.label.is_none() {
            for output in &amounts.sent {
                let mut entry = Value::object();
                self.push_address(output, &mut entry);
                put(&mut entry, "category", Value::str("send"));
                let amount = output.amount.saturating_neg();
                put(&mut entry, "amount", value_from_amount(amount));
                if let Some(book) = state.find_address_book_entry(&output.destination, false) {
                    put(&mut entry, "label", Value::str(book.label()));
                }
                put(&mut entry, "vout", Value::uint(output.vout.into()));
                let fee = amounts.fee.saturating_neg();
                put(&mut entry, "fee", value_from_amount(fee));
                if self.long {
                    wallet_tx_to_json(self.request, st, state, tx, &mut entry)?;
                }
                put(&mut entry, "abandoned", abandoned.clone());
                out.push(entry);
            }
        }
        let depth = state.depth(tx);
        if amounts.received.is_empty() || depth < min_depth {
            return Ok(());
        }
        let category = if !tx.is_coin_base() {
            "receive"
        } else if depth < 1 {
            "orphan"
        } else if state.is_immature_coin_base(tx) {
            "immature"
        } else {
            "generate"
        };
        for output in &amounts.received {
            let book = state.find_address_book_entry(&output.destination, false);
            let label = book.map(|book| book.label()).unwrap_or_default();
            if self.label.is_some_and(|only| only != label) {
                continue;
            }
            let mut entry = Value::object();
            self.push_address(output, &mut entry);
            push_parent_descriptors(st, state, &output.script, &mut entry)?;
            put(&mut entry, "category", Value::str(category));
            put(&mut entry, "amount", value_from_amount(output.amount));
            if book.is_some() {
                put(&mut entry, "label", Value::str(label));
            }
            put(&mut entry, "vout", Value::uint(output.vout.into()));
            put(&mut entry, "abandoned", abandoned.clone());
            if self.long {
                wallet_tx_to_json(self.request, st, state, tx, &mut entry)?;
            }
            out.push(entry);
        }
        Ok(())
    }
}

fn list(entries: impl IntoIterator<Item = Value>) -> Value {
    let mut array = Value::array();
    for entry in entries {
        push(&mut array, entry);
    }
    array
}

/// `listtransactions` (`core:src/wallet/rpc/transactions.cpp:435-539`).
pub(super) fn list_transactions(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let mut label = None;
    let given = request.param(0);
    if !given.is_null() && given.get_str_bytes()? != b"*" {
        let given = label_from_value(given)?;
        if given.is_empty() {
            return Err(invalid(
                "Label argument must be a valid label name or \"*\".",
            ));
        }
        label = Some(given);
    }
    let count = number::<i32>(request.param(1), 10)?;
    let from = number::<i32>(request.param(2), 0)?;
    let count = usize::try_from(count).map_err(|_| invalid("Negative count"))?;
    let from = usize::try_from(from).map_err(|_| invalid("Negative from"))?;
    let until = count.saturating_add(from);

    let mut newest_first = Vec::new();
    {
        let guard = wallet.lock();
        let listing = Listing {
            request,
            st: &guard.storage,
            state: &guard.state,
            long: true,
            label,
            include_change: false,
        };
        for tx in guard.state.ordered().rev() {
            listing.add(tx, 0, &mut newest_first)?;
            if newest_first.len() >= until {
                break;
            }
        }
    }
    newest_first.truncate(until);
    newest_first.drain(..from.min(newest_first.len()));
    Ok(list(newest_first.into_iter().rev()))
}

/// `listsinceblock` (`core:src/wallet/rpc/transactions.cpp:570-688`). The transactions are in the order of their txids, which in Core is that of
/// a hash table.
pub(super) fn list_since_block(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let last = state.last_block_hash();
    // The block, the height of the last of its ancestors in the active chain, and its height.
    let mut since = None;
    let given = request.param(0);
    if !given.is_null() && !given.get_str_bytes()?.is_empty() {
        let block = BlockHash(parse_hash(given, "blockhash")?);
        let found = st.chain.find_common_ancestor(&block, &last)?;
        let (Some(ancestor), Some(own)) = (found.ancestor, found.block1) else {
            return Err(not_found("Block not found"));
        };
        since = Some((block, ancestor.height, own.height));
    }
    let mut target = 1;
    if !request.param(1).is_null() {
        target = request.param(1).get_int::<i32>()?;
        if target < 1 {
            return Err(invalid("Invalid parameter"));
        }
    }
    let include_removed = flag(request.param(3), true)?;
    let include_change = flag(request.param(4), false)?;
    let label = match request.param(5) {
        label if label.is_null() => None,
        label => Some(label_from_value(label)?),
    };
    let listing = Listing {
        request,
        st,
        state,
        long: true,
        label,
        include_change,
    };
    let count = state.last_block_height().saturating_add(1);
    let depth = since.map(|(_, height, _)| count.saturating_sub(height));

    let mut transactions = Vec::new();
    for tx in state.txs.values() {
        if depth.is_none_or(|depth| state.depth(tx).saturating_abs() < depth) {
            listing.add(tx, 0, &mut transactions)?;
        }
    }

    let mut removed = Vec::new();
    if let Some((mut block, height, own)) = since
        && include_removed
    {
        for at in (height.saturating_add(1)..=own).rev() {
            let cannot_read = || error(RpcErrorCode::InternalError, "Can't read block from disk");
            let txs = st.chain.block(&block)?.ok_or_else(cannot_read)?;
            for tx in &txs {
                if let Some(tx) = state.wallet_tx(&tx.txid()) {
                    listing.add(tx, -100_000_000, &mut removed)?;
                }
            }
            block = st
                .chain
                .find_ancestor_by_height(&block, at.saturating_sub(1))?
                .ok_or_else(cannot_read)?
                .hash;
        }
    }

    let target = target.min(count);
    let last_block = st
        .chain
        .find_ancestor_by_height(&last, count.saturating_sub(target))?
        .ok_or(WalletError::Internal("The last block has no such ancestor"))?;
    let mut result = Value::object();
    put(&mut result, "transactions", list(transactions));
    if include_removed {
        put(&mut result, "removed", list(removed));
    }
    put(
        &mut result,
        "lastblock",
        Value::str(last_block.hash.to_string()),
    );
    Ok(result)
}

/// `gettransaction` (`core:src/wallet/rpc/transactions.cpp:692-804`).
pub(super) fn get_transaction(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let txid = txid(request.param(0))?;
    let verbose = flag(request.param(2), false)?;
    let tx = state
        .wallet_tx(&txid)
        .ok_or_else(|| not_found("Invalid or non-wallet transaction id"))?;
    let credit = state.cached_tx_credit(st, tx, false)?;
    let debit = state.cached_tx_debit(tx, false)?;
    let net = credit.saturating_sub(debit);
    let from_me = state.cached_tx_is_from_me(tx);
    let fee = if from_me {
        value_out(tx.tx())?.saturating_sub(debit)
    } else {
        0
    };
    let mut entry = Value::object();
    let amount = net.saturating_sub(fee);
    put(&mut entry, "amount", value_from_amount(amount));
    if from_me {
        put(&mut entry, "fee", value_from_amount(fee));
    }
    wallet_tx_to_json(request, st, state, tx, &mut entry)?;
    let mut details = Vec::new();
    Listing {
        request,
        st,
        state,
        long: false,
        label: None,
        include_change: false,
    }
    .add(tx, 0, &mut details)?;
    put(&mut entry, "details", list(details));
    put(&mut entry, "hex", Value::str(encode_hex_tx(tx.tx())));
    if verbose {
        let is_change = |output: &TxOut| state.output_is_change(st, output);
        let decoded = tx_to_value(tx.tx(), st.params, &is_change);
        put(&mut entry, "decoded", decoded);
    }
    append_last_processed_block(&mut entry, state);
    Ok(entry)
}

/// `abandontransaction` (`core:src/wallet/rpc/transactions.cpp:808-846`).
pub(super) fn abandon_transaction(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let txid = txid(request.param(0))?;
    if state.wallet_tx(&txid).is_none() {
        return Err(not_found("Invalid or non-wallet transaction id"));
    }
    if !state.abandon_transaction(st, &txid)? {
        return Err(not_found("Transaction not eligible for abandonment"));
    }
    Ok(Value::NULL)
}

/// `rescanblockchain` (`core:src/wallet/rpc/transactions.cpp:850-942`).
pub(super) fn rescan_blockchain(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let mut reserver = RescanReserver::new(wallet.shared());
    if !reserver.reserve(true) {
        return Err(error(
            RpcErrorCode::WalletError,
            "Wallet is currently rescanning. Abort existing rescan or wait.",
        ));
    }
    let failed = |text: &str| error(RpcErrorCode::MiscError, text);
    let _relock = wallet.relock_guard();
    let mut start_height = 0;
    let mut stop_height = None;
    let start_block;
    {
        let guard = wallet.lock();
        let (st, state) = (&guard.storage, &guard.state);
        ensure_unlocked(st)?;
        let tip = state.last_block_height();
        if !request.param(0).is_null() {
            start_height = request.param(0).get_int::<i32>()?;
            if start_height < 0 || start_height > tip {
                return Err(invalid("Invalid start_height"));
            }
        }
        if !request.param(1).is_null() {
            let stop = request.param(1).get_int::<i32>()?;
            if stop < 0 || stop > tip {
                return Err(invalid("Invalid stop_height"));
            }
            if stop < start_height {
                return Err(invalid("stop_height must be greater than start_height"));
            }
            stop_height = Some(stop);
        }
        let last = state.last_block_hash();
        if !st.chain.has_blocks(&last, start_height, stop_height)? {
            if st.chain.have_pruned()?
                && st
                    .chain
                    .prune_height()?
                    .is_some_and(|height| height >= start_height)
            {
                return Err(failed(
                    "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height.",
                ));
            }
            if st.chain.has_assumed_valid_chain()? {
                return Err(failed(
                    "Failed to rescan unavailable blocks likely due to an in-progress assumeutxo background sync. Check logs or getchainstates RPC for assumeutxo background sync progress and try again later.",
                ));
            }
            return Err(failed(
                "Failed to rescan unavailable blocks, potentially caused by data corruption. If the issue persists you may want to reindex (see -reindex option).",
            ));
        }
        start_block = st
            .chain
            .find_ancestor_by_height(&last, start_height)?
            .ok_or(WalletError::Internal("The last block has no such ancestor"))?
            .hash;
    }
    let result = scan_for_wallet_transactions(
        &mut Access::Free(&wallet),
        start_block,
        start_height,
        stop_height,
        &reserver,
        false,
    )?;
    match result.status {
        ScanStatus::Success => {}
        ScanStatus::Failure => {
            return Err(failed("Rescan failed. Potentially corrupted data files."));
        }
        ScanStatus::UserAbort => return Err(failed("Rescan aborted.")),
    }
    let mut response = Value::object();
    put(
        &mut response,
        "start_height",
        Value::int(start_height.into()),
    );
    let stop = match result.last_scanned_height {
        Some(height) => Value::int(height.into()),
        None => Value::NULL,
    };
    put(&mut response, "stop_height", stop);
    Ok(response)
}

/// `abortrescan` (`core:src/wallet/rpc/transactions.cpp:946-969`).
pub(super) fn abort_rescan(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    if !wallet.is_scanning() || wallet.is_aborting_rescan() {
        return Ok(Value::bool(false));
    }
    wallet.abort_rescan();
    Ok(Value::bool(true))
}
