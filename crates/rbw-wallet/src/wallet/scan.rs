//! Rescans: `ScanForWalletTransactions`, `RescanFromTime`, `WalletRescanReserver` and the filter for fast rescans
//! (`core:src/wallet/wallet.cpp:318-371`, `:1845-2048`, `core:src/wallet/wallet.h:1113-1158`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rbw_keys::Script;
use rbw_spkm::{DescriptorScriptPubKeyMan, ScriptPubKeyMan};
use rbw_walletdb::records::DescriptorId;
use rbw_walletdb::wallet_tx::BlockHash;

use super::{Shared, State, Storage, Wallet};
use crate::chain::TIMESTAMP_WINDOW;
use crate::error::WalletError;
use crate::transaction::SyncTxState;

/// How often a scan says how far it is, in milliseconds.
const INTERVAL: u64 = 60_000;

/// How a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanStatus {
    /// Whole.
    #[default]
    Success,
    /// A block could not be read or is not in the chain any more.
    Failure,
    /// Aborted, or the process ends.
    UserAbort,
}

/// `ScanResult` (`core:src/wallet/wallet.h:644-658`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanResult {
    /// How it ended.
    pub status: ScanStatus,
    /// The last block that was scanned.
    pub last_scanned_block: Option<BlockHash>,
    /// Its height.
    pub last_scanned_height: Option<i32>,
    /// The last block that could not be scanned.
    pub last_failed_block: Option<BlockHash>,
}

/// `WalletRescanReserver` (`core:src/wallet/wallet.h:1113-1158`): one scan at a time.
#[derive(Debug)]
pub struct RescanReserver {
    shared: Arc<Shared>,
    reserved: bool,
}

impl RescanReserver {
    /// Reserves nothing yet.
    pub fn new(wallet: &Arc<Shared>) -> Self {
        Self {
            shared: Arc::clone(wallet),
            reserved: false,
        }
    }

    /// `reserve`: false while another scan runs. Core asserts that it was not called before.
    pub fn reserve(&mut self, with_passphrase: bool) -> bool {
        let shared = &self.shared;
        if self.reserved || shared.scanning.swap(true, Ordering::SeqCst) {
            return false;
        }
        // An abort asked for from now on is for this scan.
        shared.abort_rescan.store(false, Ordering::SeqCst);
        shared
            .scanning_with_passphrase
            .store(with_passphrase, Ordering::SeqCst);
        shared
            .scanning_start
            .store(shared.host.steady_millis(), Ordering::SeqCst);
        shared.set_scanning_progress(0.0);
        self.reserved = true;
        true
    }

    /// `isReserved`.
    pub fn is_reserved(&self) -> bool {
        self.reserved && self.shared.scanning.load(Ordering::SeqCst)
    }

    fn now(&self) -> u64 {
        self.shared.host.steady_millis()
    }
}

impl Drop for RescanReserver {
    fn drop(&mut self) {
        if self.reserved {
            self.shared.scanning.store(false, Ordering::SeqCst);
            self.shared
                .scanning_with_passphrase
                .store(false, Ordering::SeqCst);
        }
    }
}

impl Shared {
    /// `AbortRescan`.
    pub fn abort_rescan(&self) {
        self.abort_rescan.store(true, Ordering::SeqCst);
    }

    /// `IsAbortingRescan`.
    pub fn is_aborting_rescan(&self) -> bool {
        self.abort_rescan.load(Ordering::SeqCst)
    }

    /// `IsScanning`.
    pub fn is_scanning(&self) -> bool {
        self.scanning.load(Ordering::SeqCst)
    }

    /// `IsScanningWithPassphrase`.
    pub fn is_scanning_with_passphrase(&self) -> bool {
        self.scanning_with_passphrase.load(Ordering::SeqCst)
    }

    /// `ScanningDuration`, in milliseconds.
    pub fn scanning_duration(&self) -> u64 {
        if self.is_scanning() {
            self.host
                .steady_millis()
                .saturating_sub(self.scanning_start.load(Ordering::SeqCst))
        } else {
            0
        }
    }

    /// `ScanningProgress`.
    pub fn scanning_progress(&self) -> f64 {
        if self.is_scanning() {
            f64::from_bits(self.scanning_progress.load(Ordering::SeqCst))
        } else {
            0.0
        }
    }

    fn set_scanning_progress(&self, progress: f64) {
        self.scanning_progress
            .store(progress.to_bits(), Ordering::SeqCst);
    }
}

/// The wallet of a scan: one that nobody holds, which is locked for each block (WE-012), or one whose lock the caller has
/// (`AttachChain`).
#[derive(Debug)]
pub enum Access<'a> {
    /// Locked as needed.
    Free(&'a Wallet),
    /// Locked already.
    Held(&'a Storage, &'a mut State),
}

impl Access<'_> {
    fn shared(&self) -> Arc<Shared> {
        match self {
            Self::Free(wallet) => Arc::clone(wallet.shared()),
            Self::Held(st, _) => Arc::clone(st.shared()),
        }
    }

    fn with<R>(&mut self, f: impl FnOnce(&Storage, &mut State) -> R) -> R {
        match self {
            Self::Free(wallet) => {
                let mut guard = wallet.lock();
                let (st, state) = guard.split();
                f(st, state)
            }
            Self::Held(st, state) => f(st, state),
        }
    }
}

/// `FastWalletRescanFilter` (`core:src/wallet/wallet.cpp:318-371`): the scripts of the wallet, for the filters of blocks.
struct FastRescanFilter {
    last_range_ends: BTreeMap<DescriptorId, i32>,
    scripts: BTreeSet<Vec<u8>>,
}

impl FastRescanFilter {
    fn new(managers: &[Arc<DescriptorScriptPubKeyMan>]) -> Self {
        let mut filter = Self {
            last_range_ends: BTreeMap::new(),
            scripts: BTreeSet::new(),
        };
        for manager in managers {
            filter.add(manager.get_script_pub_keys_from(0));
            if manager.is_hd_enabled() {
                filter
                    .last_range_ends
                    .insert(manager.get_id(), manager.get_end_range());
            }
        }
        filter
    }

    fn add(&mut self, scripts: BTreeSet<Script>) {
        self.scripts
            .extend(scripts.into_iter().map(|script| script.as_bytes().to_vec()));
    }

    /// `UpdateIfNeeded`: the scripts a manager made since.
    fn update_if_needed(&mut self, managers: &[Arc<DescriptorScriptPubKeyMan>]) {
        for manager in managers {
            let end = manager.get_end_range();
            let Some(last) = self.last_range_ends.get_mut(&manager.get_id()) else {
                continue;
            };
            if end > *last {
                let from = *last;
                *last = end;
                self.add(manager.get_script_pub_keys_from(from));
            }
        }
    }
}

/// `RescanFromTime` (`core:src/wallet/wallet.cpp:1857-1877`): the time from which on everything was scanned.
pub fn rescan_from_time(
    wallet: &Wallet,
    start_time: i64,
    reserver: &RescanReserver,
) -> Result<i64, WalletError> {
    let start = wallet
        .chain
        .find_first_block_with_time_and_height(start_time.saturating_sub(TIMESTAMP_WINDOW), 0)?;
    let blocks = match &start {
        Some(start) => wallet
            .lock()
            .state
            .last_block_height()
            .saturating_sub(start.height)
            .saturating_add(1),
        None => 0,
    };
    wallet.wallet_log(format!("RescanFromTime: Rescanning last {blocks} blocks"));
    let Some(start) = start else {
        return Ok(start_time);
    };
    let result = scan_for_wallet_transactions(
        &mut Access::Free(wallet),
        start.hash,
        start.height,
        None,
        reserver,
        false,
    )?;
    if result.status == ScanStatus::Failure {
        let failed = result.last_failed_block.unwrap_or(BlockHash::ZERO);
        let found = wallet
            .chain
            .find_block(&failed)?
            .ok_or(WalletError::Internal(
                "A block that was scanned is not known",
            ))?;
        return Ok(found
            .max_time
            .saturating_add(TIMESTAMP_WINDOW)
            .saturating_add(1));
    }
    Ok(start_time)
}

/// `ScanForWalletTransactions` (`core:src/wallet/wallet.cpp:1900-2048`). Core asserts that the reserver has reserved. The chain not answering
/// ends it with an error.
pub fn scan_for_wallet_transactions(
    wallet: &mut Access<'_>,
    start_block: BlockHash,
    start_height: i32,
    max_height: Option<i32>,
    reserver: &RescanReserver,
    save_progress: bool,
) -> Result<ScanResult, WalletError> {
    if !reserver.is_reserved() {
        return Err(WalletError::internal("The rescan is not reserved"));
    }
    let shared = wallet.shared();
    let chain = Arc::clone(&shared.chain);
    let start_time = reserver.now();
    let mut current_time = start_time;
    let mut block_hash = start_block;
    let mut result = ScanResult::default();
    // The blocks the filters said to skip; sampled and checked after the scan (spec/04 CS-042 rule 5).
    let mut skipped: Vec<(i32, BlockHash)> = Vec::new();

    let mut filter = if chain.has_block_filter_index()? {
        let managers = wallet.with(|_, state| state.all_script_pub_key_mans());
        Some(FastRescanFilter::new(&managers))
    } else {
        None
    };
    shared.wallet_log(format!(
        "Rescan started from block {start_block}... ({})",
        if filter.is_some() {
            "fast variant using block filters"
        } else {
            "slow variant inspecting all blocks"
        }
    ));

    let mut tip_hash = wallet.with(|_, state| state.last_block_hash());
    let mut end_hash = tip_hash;
    if let Some(max_height) = max_height
        && let Some(found) = chain.find_ancestor_by_height(&tip_hash, max_height)?
    {
        end_hash = found.hash;
    }
    let progress_begin = chain.guess_verification_progress(&block_hash)?;
    let mut progress_end = chain.guess_verification_progress(&end_hash)?;
    let mut progress_current = progress_begin;
    let mut block_height = start_height;
    while !shared.is_aborting_rescan() && !chain.shutdown_requested() {
        let range = progress_end - progress_begin;
        shared.set_scanning_progress(if range > 0.0 {
            (progress_current - progress_begin) / range
        } else {
            0.0
        });

        let now = reserver.now();
        let next_interval = now >= current_time.saturating_add(INTERVAL);
        if next_interval {
            current_time = now;
            shared.wallet_log(format!(
                "Still rescanning. At block {block_height}. Progress={progress_current:.6}"
            ));
        }

        let mut fetch_block = true;
        if let Some(filter) = &mut filter {
            let managers = wallet.with(|_, state| state.all_script_pub_key_mans());
            filter.update_if_needed(&managers);
            match chain.block_filter_matches_any(&block_hash, &filter.scripts)? {
                Some(true) => shared.host.log_debug(
                    "scan",
                    format!(
                        "Fast rescan: inspect block {block_height} [{block_hash}] (filter matched)"
                    ),
                ),
                Some(false) => {
                    skipped.push((block_height, block_hash));
                    result.last_scanned_block = Some(block_hash);
                    result.last_scanned_height = Some(block_height);
                    fetch_block = false;
                }
                None => shared.host.log_debug(
                    "scan",
                    format!(
                        "Fast rescan: inspect block {block_height} [{block_hash}] (WARNING: block filter not found!)"
                    ),
                ),
            }
        }

        // Before the block is read, which is slow: there may be a reorg meanwhile.
        let found = chain.find_block(&block_hash)?;
        let still_active = found.as_ref().is_some_and(|found| found.in_active_chain);
        let next = found.and_then(|found| found.next);

        if fetch_block {
            let locator = if save_progress && next_interval {
                chain.locator(&block_hash)?
            } else {
                None
            };
            if let Some(transactions) = chain.block(&block_hash)? {
                if !still_active {
                    // Not to say of transactions that they are in a block they are not in.
                    result.last_failed_block = Some(block_hash);
                    result.status = ScanStatus::Failure;
                    break;
                }
                wallet.with(|st, state| -> Result<(), WalletError> {
                    for (position, tx) in (0i32..).zip(&transactions) {
                        let confirmed = SyncTxState::Confirmed {
                            block: block_hash,
                            height: block_height,
                            position,
                        };
                        state.sync_transaction(st, tx, &tx.txid(), confirmed, true)?;
                    }
                    if let Some(locator) = locator.as_ref().filter(|locator| !locator.0.is_empty())
                    {
                        st.wallet_log(format!("Saving scan progress {block_height}."));
                        let _ = st.batch()?.write_best_block(locator);
                    }
                    Ok(())
                })?;
                result.last_scanned_block = Some(block_hash);
                result.last_scanned_height = Some(block_height);
            } else {
                result.last_failed_block = Some(block_hash);
                result.status = ScanStatus::Failure;
            }
        }
        if max_height.is_some_and(|max| block_height >= max) {
            break;
        }
        if block_height >= wallet.with(|_, state| state.last_block_height()) {
            break;
        }
        let Some(next) = next else {
            break;
        };
        block_hash = next;
        block_height = block_height.saturating_add(1);
        progress_current = chain.guess_verification_progress(&block_hash)?;
        let previous_tip = tip_hash;
        tip_hash = wallet.with(|_, state| state.last_block_hash());
        if max_height.is_none() && previous_tip != tip_hash {
            progress_end = chain.guess_verification_progress(&tip_hash)?;
        }
    }
    // A filter can refuse a block that holds a payment of the wallet's, and the wallet believes it.
    // Spot-check a sample of the skipped blocks: fetch them and look with our own eyes. A node that lies
    // in its filters is caught here, or the lie stands where no one looked (`spec/04` CS-042 rule 5).
    if !skipped.is_empty() && result.status == ScanStatus::Success {
        const SPOT_CHECK: usize = 16;
        let step = skipped.len().div_ceil(SPOT_CHECK);
        let mut checked = 0usize;
        let mut liar: Option<(i32, BlockHash)> = None;
        for (into, &(height, hash)) in skipped.iter().enumerate() {
            if into % step != 0 {
                continue;
            }
            checked += 1;
            let txs = chain.block(&hash)?;
            let Some(transactions) = txs else {
                // The filter said "no" and the node cannot show the block to check: the scan cannot claim
                // it covered this block.
                shared.wallet_log(format!(
                    "Fast rescan: the node cannot serve block {height} ({hash}), which the filters had skipped; the scan failed"
                ));
                result.status = ScanStatus::Failure;
                result.last_failed_block = Some(hash);
                break;
            };
            let found = wallet.with(|st, state| {
                transactions.iter().any(|tx| {
                    tx.outputs.iter().any(|out| st.is_mine(&out.script_pub_key))
                        || tx
                            .inputs
                            .iter()
                            .any(|input| state.is_mine_output(st, &input.prevout))
                })
            });
            if found {
                liar = Some((height, hash));
                break;
            }
        }
        if let Some((height, hash)) = liar {
            shared.wallet_log(format!(
                "Fast rescan: the filter of block {height} ({hash}) denies it holds a transaction of ours, and it does; the node's filters cannot be trusted"
            ));
            result.status = ScanStatus::Failure;
            result.last_failed_block = Some(hash);
        } else {
            shared.wallet_log(format!(
                "Fast rescan: {} blocks skipped by the filters, {checked} of them checked by hand",
                skipped.len(),
            ));
        }
    }
    if max_height.is_none() {
        shared.wallet_log("Scanning current mempool transactions.");
        wallet.with(|st, state| {
            let mut first_error = Ok(());
            chain.request_mempool_transactions(&mut |tx| {
                if first_error.is_ok() {
                    first_error = state.tx_added_to_mempool(st, tx);
                }
                state.touches(tx)
            })?;
            first_error
        })?;
    }
    if shared.is_aborting_rescan() {
        shared.wallet_log(format!(
            "Rescan aborted at block {block_height}. Progress={progress_current:.6}"
        ));
        result.status = ScanStatus::UserAbort;
    } else if chain.shutdown_requested() {
        shared.wallet_log(format!(
            "Rescan interrupted by shutdown request at block {block_height}. Progress={progress_current:.6}"
        ));
        result.status = ScanStatus::UserAbort;
    } else {
        shared.wallet_log(format!(
            "Rescan completed in {:>15}ms",
            reserver.now().saturating_sub(start_time)
        ));
    }
    Ok(result)
}
