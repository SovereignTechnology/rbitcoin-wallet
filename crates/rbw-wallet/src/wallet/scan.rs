//! Rescans: `ScanForWalletTransactions`, `RescanFromTime`, `WalletRescanReserver` and the filter for fast rescans
//! (`core:src/wallet/wallet.cpp:318-371`, `:1845-2048`, `core:src/wallet/wallet.h:1113-1158`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rbw_keys::{OutPoint, Script};
use rbw_spkm::{DescriptorScriptPubKeyMan, ScriptPubKeyMan};
use rbw_walletdb::records::{DescriptorId, Locator};
use rbw_walletdb::wallet_tx::BlockHash;

use super::create::read_best_block;
use super::{Shared, State, Storage, Unread, Wallet};
use crate::chain::{Chain, TIMESTAMP_WINDOW, outputs_of};
use crate::error::WalletError;
use crate::transaction::{BlockTime, SyncTxState};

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

impl ScanResult {
    fn fail(&mut self, block: BlockHash) {
        self.status = ScanStatus::Failure;
        self.last_failed_block = Some(block);
    }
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

/// How many skipped blocks the spot check fetches at most.
const SPOT_CHECK: usize = 16;

/// The places in a list of `skipped` blocks the spot check fetches, in order: every one, when there are at most
/// [`SPOT_CHECK`]; else that many, drawn with the host's strong randomness, so that a node cannot know which of its
/// filters will be checked (`spec/04` CS-042 rule 5).
fn spot_check_sample(skipped: usize, host: &dyn crate::chain::Host) -> BTreeSet<usize> {
    if skipped <= SPOT_CHECK {
        return (0..skipped).collect();
    }
    let mut sample = BTreeSet::new();
    let mut draws = [0u8; 8 * SPOT_CHECK];
    // Each round adds at least one place unless every draw repeats one already taken; a bound keeps a host whose
    // randomness repeats from looping for ever.
    for _ in 0..64 {
        host.random(&mut draws);
        for draw in draws.as_chunks::<8>().0 {
            // The bias of a 64-bit draw taken modulo a count of blocks is below 2^-40.
            let place = u64::from_le_bytes(*draw) % u64::try_from(skipped).unwrap_or(u64::MAX);
            if sample.len() < SPOT_CHECK {
                sample.insert(usize::try_from(place).unwrap_or_default());
            }
        }
        if sample.len() == SPOT_CHECK {
            break;
        }
    }
    sample
}

/// The blocks that a scan passes by on the word of their filters. A filter can deny a payment of the wallet's, and the
/// wallet believes it. So a sample of them is fetched and looked at with our own eyes: a node that lies in its filters is
/// caught here, or the lie stands where no one looked (`spec/04` CS-042 rule 5).
#[derive(Default)]
struct Skipped {
    /// Those of which no sample was checked yet: height, hash, and how often the script set had grown.
    blocks: Vec<(i32, BlockHash, u32)>,
    /// How many there were before them, and how many of those were checked.
    passed: usize,
    checked: usize,
    /// A filter was found to lie.
    lied: bool,
}

impl Skipped {
    /// Checks a sample of the blocks that were skipped since the last time: the block that the scan fails with, if there is
    /// one.
    fn check(
        &mut self,
        wallet: &mut Access<'_>,
        chain: &dyn Chain,
        filter: &FastRescanFilter,
    ) -> Result<Option<BlockHash>, WalletError> {
        let shared = wallet.shared();
        let sample = spot_check_sample(self.blocks.len(), shared.host.as_ref());
        for &(height, hash, grown) in sample.iter().filter_map(|&into| self.blocks.get(into)) {
            let Some(transactions) = chain.block(&hash)? else {
                // The filter said "no" and the node cannot show the block to check: the scan cannot claim
                // it covered this block.
                shared.wallet_log(format!(
                    "Fast rescan: the node cannot serve block {height} ({hash}), which the filters had skipped; the scan failed"
                ));
                return Ok(Some(hash));
            };
            // Judged by the scripts the filter was asked about: a script the set took in later, when a later block
            // made a keypool longer, was not in the question, and a full scan passes that block by too (rule 1).
            let found = wallet.with(|_, state| {
                transactions.iter().any(|tx| {
                    tx.outputs
                        .iter()
                        .any(|out| filter.held(&out.script_pub_key, grown))
                        || tx.inputs.iter().any(|input| {
                            state
                                .output(&input.prevout)
                                .is_some_and(|out| filter.held(&out.script_pub_key, grown))
                        })
                })
            });
            if found {
                shared.wallet_log(format!(
                    "Fast rescan: the filter of block {height} ({hash}) denies it holds a transaction of ours, and it does; the node's filters cannot be trusted"
                ));
                self.lied = true;
                return Ok(Some(hash));
            }
        }
        self.passed = self.passed.saturating_add(self.blocks.len());
        self.checked = self.checked.saturating_add(sample.len());
        self.blocks.clear();
        Ok(None)
    }
}

/// `FastWalletRescanFilter` (`core:src/wallet/wallet.cpp:318-371`): the scripts of the wallet, for the filters of blocks.
struct FastRescanFilter {
    last_range_ends: BTreeMap<DescriptorId, i32>,
    /// What the filters are asked about: the scripts of the wallet's managers, as Core's, and those of the outputs that
    /// its transactions that are not confirmed spend (`spec/04` CS-042 rule 4).
    scripts: BTreeSet<Vec<u8>>,
    /// Ours, for the spot check (`spec/04` CS-042 rule 5): how many times the managers' scripts have grown, and the
    /// count at which each of them joined. A block the filters skipped was asked about the scripts of its own time
    /// only. The spent outputs' scripts are not among them: the spot check judges by the wallet's scripts.
    grown: u32,
    joined: BTreeMap<Vec<u8>, u32>,
}

impl FastRescanFilter {
    fn new(managers: &[Arc<DescriptorScriptPubKeyMan>]) -> Self {
        let mut filter = Self {
            last_range_ends: BTreeMap::new(),
            scripts: BTreeSet::new(),
            grown: 0,
            joined: BTreeMap::new(),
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
        self.grown = self.grown.saturating_add(1);
        for script in scripts {
            let bytes = script.as_bytes().to_vec();
            // A spent output's script may be in the question already; it joins the wallet's scripts now all the same.
            self.joined.entry(bytes.clone()).or_insert(self.grown);
            self.scripts.insert(bytes);
        }
    }

    /// The scripts of outputs that the wallet's transactions spend (rule 4). The set does not grow for the spot check.
    fn add_spent(&mut self, scripts: BTreeSet<Vec<u8>>) {
        self.scripts.extend(scripts);
    }

    /// Whether the wallet's scripts held `script` when they had grown `grown` times.
    fn held(&self, script: &Script, grown: u32) -> bool {
        self.joined
            .get(script.as_bytes())
            .is_some_and(|&joined| joined <= grown)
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

/// The scripts of the outputs that the wallet's transactions that are not confirmed spend (`spec/04` CS-042 rule 4). A
/// block that spends one of those outputs again conflicts with the transaction, and BIP158 puts the script of every
/// output a block spends in its filter, so the block matches even when the output was never the wallet's.
///
/// The wallet's record gives an output whose transaction it has. For the others the node gives the transactions that
/// made them, each once, in one request; an answer that is not the transaction asked for is not taken. The node cannot
/// give another script for an output, since the script is part of the transaction its txid names; it can only keep the
/// transaction back, or have pruned it. Then a block that spends the output again is not matched, and the transaction
/// stays inactive where a full scan marks it conflicted, as with Core's fast rescan.
///
/// Taken once, when the scan starts: a transaction the wallet takes in later is in a block of this scan, or comes from
/// the mempool, and the mempool holds nothing that the active chain spends again.
fn spent_scripts(
    wallet: &mut Access<'_>,
    chain: &dyn Chain,
) -> Result<BTreeSet<Vec<u8>>, WalletError> {
    let (mut scripts, unknown) = wallet.with(|_, state| {
        let mut scripts = BTreeSet::new();
        let mut unknown = BTreeSet::new();
        let pending = state
            .txs
            .values()
            .filter(|wtx| !wtx.is_confirmed() && !wtx.is_coin_base());
        for wtx in pending {
            for input in &wtx.tx().inputs {
                match state.output(&input.prevout) {
                    Some(out) => {
                        scripts.insert(out.script_pub_key.as_bytes().to_vec());
                    }
                    None => {
                        unknown.insert(input.prevout);
                    }
                }
            }
        }
        (scripts, unknown)
    });
    let unknown: Vec<OutPoint> = unknown.into_iter().collect();
    for out in outputs_of(chain, &unknown)?.into_iter().flatten() {
        scripts.insert(out.script_pub_key.as_bytes().to_vec());
    }
    // BIP158 leaves an empty script out of every filter.
    scripts.retain(|script| !script.is_empty());
    Ok(scripts)
}

impl State {
    /// Before an import is stored whose blocks begin at a time: the record in the file goes back to the block before them,
    /// so that a process that ends before they are read leaves them to the next one (`spec/04` CS-012). What an earlier
    /// import has left there stays there.
    ///
    /// Not with a node that prunes: the blocks can be gone by the next load, which then fails.
    pub(crate) fn leave_unread(
        &mut self,
        st: &Storage,
        start_time: i64,
    ) -> Result<(), WalletError> {
        let chain = st.chain.as_ref();
        if chain.have_pruned()? {
            return Ok(());
        }
        let Some(start) = chain.find_first_block_with_time_and_height(
            start_time.saturating_sub(TIMESTAMP_WINDOW),
            0,
        )?
        else {
            return Ok(());
        };
        if self
            .unread
            .as_ref()
            .is_some_and(|unread| unread.height <= start.height)
        {
            return Ok(());
        }
        // An empty locator stands for the first block.
        let before = match start.height.checked_sub(1).filter(|height| *height >= 0) {
            Some(height) => match chain.find_ancestor_by_height(&start.hash, height)? {
                Some(before) => chain.locator(&before.hash)?,
                None => None,
            },
            None => None,
        };
        let unread = Unread {
            height: start.height,
            before: before.unwrap_or_default(),
        };
        st.batch()?.write_best_block(&unread.before)?;
        self.unread = Some(unread);
        Ok(())
    }

    /// The blocks that imports have not read.
    pub(crate) fn unread(&self) -> Option<Unread> {
        self.unread.clone()
    }

    /// Sets what imports have not read back to what it was before this one, and the record with it. When that is not written
    /// now, it is with the next block.
    pub(crate) fn set_unread(&mut self, st: &Storage, unread: Option<Unread>) {
        self.unread = unread;
        self.best_block_is_due |= self.write_best_block(st).is_err();
    }

    /// Writes down how far a scan has come that began at `start`. One that began after blocks that are unread leaves the record
    /// before them.
    fn save_progress(
        &mut self,
        st: &Storage,
        start: i32,
        height: i32,
        locator: &Locator,
    ) -> Result<(), WalletError> {
        match &mut self.unread {
            Some(unread) if unread.height < start => return Ok(()),
            Some(unread) => {
                *unread = Unread {
                    height: height.saturating_add(1),
                    before: locator.clone(),
                };
            }
            None => {}
        }
        st.wallet_log(format!("Saving scan progress {height}."));
        let _ = st.batch()?.write_best_block(locator);
        Ok(())
    }
}

/// `RescanFromTime` (`core:src/wallet/wallet.cpp:1857-1877`): the time from which on everything was scanned. `None` when the
/// scan was cut short because the process ends, which Core does not tell from a whole one.
pub fn rescan_from_time(
    wallet: &Wallet,
    start_time: i64,
    reserver: &RescanReserver,
) -> Result<Option<i64>, WalletError> {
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
        return Ok(Some(start_time));
    };
    let save_progress = wallet.lock().state.unread.is_some();
    let result = scan_for_wallet_transactions(
        &mut Access::Free(wallet),
        start.hash,
        start.height,
        None,
        reserver,
        save_progress,
    )?;
    match result.status {
        ScanStatus::Failure => {
            let failed = result.last_failed_block.unwrap_or(BlockHash::ZERO);
            let found = wallet
                .chain
                .find_block(&failed)?
                .ok_or(WalletError::Internal(
                    "A block that was scanned is not known",
                ))?;
            Ok(Some(
                found
                    .max_time
                    .saturating_add(TIMESTAMP_WINDOW)
                    .saturating_add(1),
            ))
        }
        ScanStatus::UserAbort if !wallet.is_aborting_rescan() => Ok(None),
        ScanStatus::Success | ScanStatus::UserAbort => Ok(Some(start_time)),
    }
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
    // The blocks the filters said to skip, with how often the script set had grown then. A sample of them is checked after
    // the scan, and before its progress is saved (spec/04 CS-042 rule 5).
    let mut skipped = Skipped::default();
    // Where the file stands: it stands there again when the node's filters are found to lie.
    let record = if save_progress {
        Some(
            wallet
                .with(|st, state| Ok::<_, WalletError>((state.unread(), read_best_block(st)?)))?,
        )
    } else {
        None
    };

    let mut filter = if chain.has_block_filter_index()? {
        let managers = wallet.with(|_, state| state.all_script_pub_key_mans());
        let mut filter = FastRescanFilter::new(&managers);
        filter.add_spent(spent_scripts(wallet, chain.as_ref())?);
        Some(filter)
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
                    skipped
                        .blocks
                        .push((block_height, block_hash, filter.grown));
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
        let time = found
            .as_ref()
            .map(|found| BlockTime::Rescanned(found.max_time));
        let next = found.and_then(|found| found.next);

        if fetch_block {
            // Not past a block that was not read, nor past one that nobody has checked: the next load begins at the record.
            let locator = if save_progress && next_interval && result.status == ScanStatus::Success
            {
                if let Some(filter) = &filter
                    && let Some(failed) = skipped.check(wallet, chain.as_ref(), filter)?
                {
                    result.fail(failed);
                    break;
                }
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
                        state.sync_transaction(st, tx, &tx.txid(), confirmed, time)?;
                    }
                    match locator.as_ref().filter(|locator| !locator.0.is_empty()) {
                        Some(locator) => {
                            state.save_progress(st, start_height, block_height, locator)
                        }
                        None => Ok(()),
                    }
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
    if let Some(filter) = &filter
        && result.status == ScanStatus::Success
    {
        // Nothing is left to check when the last of them were checked before the progress was saved.
        match skipped.check(wallet, chain.as_ref(), filter)? {
            Some(failed) => result.fail(failed),
            None if skipped.passed > 0 => shared.wallet_log(format!(
                "Fast rescan: {} blocks skipped by the filters, {} of them checked by hand",
                skipped.passed, skipped.checked
            )),
            None => {}
        }
    }
    if let Some((unread, record)) = record.filter(|_| skipped.lied) {
        // It may have lied as well about blocks that were saved as read.
        wallet.with(|st, state| -> Result<(), WalletError> {
            state.unread = unread;
            let _ = st.batch()?.write_best_block(&record.unwrap_or_default());
            Ok(())
        })?;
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
        if result.status == ScanStatus::Success && max_height.is_none() {
            wallet.with(|st, state| {
                if state
                    .unread
                    .as_ref()
                    .is_some_and(|unread| start_height <= unread.height)
                {
                    state.set_unread(st, None);
                }
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{SPOT_CHECK, spot_check_sample};
    use crate::played::PlayedHost;

    /// Every skipped block up to sixteen; past that, sixteen different ones, and not the same sixteen each time.
    #[test]
    fn the_spot_check_sample() {
        let host = PlayedHost::new(0);
        assert_eq!(spot_check_sample(0, &*host).len(), 0);
        assert!(
            spot_check_sample(SPOT_CHECK, &*host)
                .into_iter()
                .eq(0..SPOT_CHECK)
        );
        let first = spot_check_sample(1000, &*host);
        assert_eq!(first.len(), SPOT_CHECK);
        assert!(first.iter().all(|&place| place < 1000));
        assert_ne!(first, spot_check_sample(1000, &*host));
    }
}
