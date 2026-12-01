//! `scantxoutset` (`core:src/rpc/blockchain.cpp:2253-2510`).
//!
//! Core goes through its set of unspent outputs. The node keeps none, so the chain is read instead, from the tip to
//! its first block: an output that no later transaction spends is unspent. The tip is taken once, and each block is
//! the parent the one before names, so the answer is that of one chain whatever happens to the tip meanwhile. A chain
//! longer than [`MAX_BLOCKS`] is refused (`spec/04-chain-sync.md` CS-046).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use rbw_chainlink::{BlockHash, ChainSource, OutPoint, RawBlock};
use rbw_coreutil::hex_str;
use rbw_descriptor::{FlatSigningProvider, infer_descriptor};
use rbw_json::Value;
use rbw_keys::{Script, SecretString};
use rbw_rpc_model::{RpcError, RpcErrorCode, value_from_amount};
use rbw_rpc_util::{eval_descriptor_string_or_object, put};

use crate::rpc::{Util, query_error, text};

/// The longest chain that is scanned. Every block of it is asked for, and read.
const MAX_BLOCKS: u32 = 50_000;

fn error(code: RpcErrorCode, message: impl Into<Vec<u8>>) -> RpcError {
    RpcError::new(code, message)
}

/// `g_scan_in_progress`, `g_scan_progress` and `g_should_abort_scan`; and the same of `scanblocks`, with
/// `g_scanfilter_progress_height`.
#[derive(Debug, Default)]
pub(crate) struct Scans {
    in_progress: AtomicBool,
    /// In percent.
    progress: AtomicU32,
    height: AtomicU32,
    should_abort: AtomicBool,
}

/// `CoinsViewScanReserver`, `BlockFiltersScanReserver`: while it is there, a scan is in progress.
pub(crate) struct Reservation<'a>(&'a Scans);

impl Scans {
    /// `reserve`: `None` when a scan is in progress.
    pub(crate) fn reserve(&self) -> Option<Reservation<'_>> {
        let was = self.in_progress.swap(true, Ordering::AcqRel);
        // Not `then_some`: a reservation that is made and dropped ends the scan that is in progress.
        (!was).then(|| Reservation(self))
    }

    /// The percentage and the height of the scan that is in progress.
    pub(crate) fn progress(&self) -> Option<(u32, u32)> {
        self.in_progress.load(Ordering::Acquire).then(|| {
            (
                self.progress.load(Ordering::Acquire),
                self.height.load(Ordering::Acquire),
            )
        })
    }

    /// Asks the scan that is in progress to end; whether there is one.
    pub(crate) fn abort(&self) -> bool {
        let running = self.in_progress.load(Ordering::Acquire);
        if running {
            self.should_abort.store(true, Ordering::Release);
        }
        running
    }

    /// A scan begins, at a height.
    pub(crate) fn begin(&self, height: u32) {
        self.should_abort.store(false, Ordering::Release);
        self.progress.store(0, Ordering::Release);
        self.height.store(height, Ordering::Release);
    }

    pub(crate) fn should_abort(&self) -> bool {
        self.should_abort.load(Ordering::Acquire)
    }

    /// `done` of `total` blocks have been looked at, the last of them at `height`. As `scanblocks` counts them.
    pub(crate) fn note(&self, done: u32, total: u32, height: u32) {
        let percent = (u64::from(done) * 100)
            .checked_div(u64::from(total))
            .and_then(|percent| u32::try_from(percent).ok());
        self.progress
            .store(percent.unwrap_or(100), Ordering::Release);
        self.height.store(height, Ordering::Release);
    }

    /// The first `done` of `blocks` have been scanned.
    fn note_progress(&self, done: u32, blocks: u32) {
        let percent = (u64::from(done) * 100 + u64::from(blocks) / 2)
            .checked_div(u64::from(blocks))
            .and_then(|percent| u32::try_from(percent).ok());
        self.progress
            .store(percent.unwrap_or(100), Ordering::Release);
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.0.progress.store(0, Ordering::Release);
        self.0.in_progress.store(false, Ordering::Release);
    }
}

/// An unspent output with one of the scripts that were asked for.
struct Found {
    value: i64,
    script: Vec<u8>,
    coinbase: bool,
    height: u32,
    block: BlockHash,
}

/// What `FindScriptPubKey` answers.
#[derive(Default)]
struct Unspent {
    /// The outputs scanned.
    count: i64,
    /// Those asked for, in the order of `std::map<COutPoint, Coin>`: by the bytes of the txid.
    found: BTreeMap<OutPoint, Found>,
}

impl Unspent {
    /// Takes in a block whose children all were. `spent` holds what they spend of this block and of earlier ones, and
    /// then what they and this block spend of earlier ones.
    fn take(
        &mut self,
        block: &RawBlock,
        height: u32,
        spent: &mut HashSet<OutPoint>,
        needles: &HashMap<Script, SecretString>,
    ) -> Option<()> {
        for transaction in block.transactions()?.iter().rev() {
            let coinbase = transaction.is_coinbase();
            if !coinbase {
                spent.extend(&transaction.spends);
            }
            for (vout, output) in (0..).zip(&transaction.outputs) {
                let outpoint = OutPoint {
                    txid: transaction.txid,
                    vout,
                };
                if spent.remove(&outpoint) {
                    continue;
                }
                let script = Script::from(output.script);
                // `CCoinsViewCache::AddCoin` leaves these out (`core:src/coins.cpp:82`).
                if script.is_unspendable() {
                    continue;
                }
                self.count += 1;
                if needles.contains_key(&script) {
                    let found = Found {
                        value: output.value,
                        script: output.script.to_vec(),
                        coinbase,
                        height,
                        block: *block.hash(),
                    };
                    self.found.insert(outpoint, found);
                }
            }
        }
        Some(())
    }
}

impl<C: ChainSource> Util<C> {
    /// `scantxoutset`.
    pub(crate) fn scan_tx_out_set(&self, params: &Value) -> Result<Value, RpcError> {
        match text(params, 0)? {
            "status" => {
                let Some((progress, _)) = self.scans.progress() else {
                    return Ok(Value::default());
                };
                let mut result = Value::object();
                put(&mut result, "progress", Value::int(progress.into()));
                Ok(result)
            }
            "abort" => Ok(Value::bool(self.scans.abort())),
            "start" => {
                let Some(_reservation) = self.scans.reserve() else {
                    return Err(error(
                        RpcErrorCode::InvalidParameter,
                        "Scan already in progress, use action \"abort\" or \"status\"",
                    ));
                };
                self.start_scan(params.at(1))
            }
            action => Err(error(
                RpcErrorCode::InvalidParameter,
                format!("Invalid action '{action}'"),
            )),
        }
    }

    fn start_scan(&self, objects: &Value) -> Result<Value, RpcError> {
        if objects.is_null() {
            return Err(error(
                RpcErrorCode::MiscError,
                "scanobjects argument is required for the start action",
            ));
        }
        // Each script with a descriptor of it, the first that comes up.
        let mut needles = HashMap::new();
        for object in objects.values() {
            let mut provider = FlatSigningProvider::new();
            let scripts =
                eval_descriptor_string_or_object(object, &mut provider, false, self.params())?;
            for script in scripts {
                let inferred = infer_descriptor(&script, &provider, self.params());
                needles
                    .entry(script)
                    .or_insert_with(|| inferred.to_string());
            }
        }

        self.scans.should_abort.store(false, Ordering::Release);
        let tip = self.chain.best_hash().map_err(query_error)?;
        let height = self
            .chain
            .header(&tip)
            .map_err(query_error)?
            .and_then(|header| header.height)
            .ok_or_else(|| error(RpcErrorCode::MiscError, "Tip of the chain not found"))?;
        if height > MAX_BLOCKS {
            return Err(error(
                RpcErrorCode::MiscError,
                format!(
                    "The chain has {height} blocks. The node keeps no set of unspent outputs, and at most {MAX_BLOCKS} blocks are scanned for them"
                ),
            ));
        }
        let mut unspent = Unspent::default();
        let success = self.find_unspent(tip, height, &needles, &mut unspent)?;

        let mut result = Value::object();
        put(&mut result, "success", Value::bool(success));
        put(&mut result, "txouts", Value::int(unspent.count));
        put(&mut result, "height", Value::int(height.into()));
        put(&mut result, "bestblock", Value::str(tip.to_hex()));
        let mut list = Value::array();
        let mut total = 0i64;
        for (outpoint, found) in unspent.found {
            total = total.saturating_add(found.value);
            let script = hex_str(&found.script);
            let descriptor = needles
                .get(&Script::from(found.script))
                .map(SecretString::expose)
                .unwrap_or_default();
            let mut one = Value::object();
            put(&mut one, "txid", Value::str(outpoint.txid.to_hex()));
            put(&mut one, "vout", Value::int(outpoint.vout.into()));
            put(&mut one, "scriptPubKey", Value::str(script));
            put(&mut one, "desc", Value::str(descriptor));
            put(&mut one, "amount", value_from_amount(found.value));
            put(&mut one, "coinbase", Value::bool(found.coinbase));
            put(&mut one, "height", Value::int(found.height.into()));
            put(&mut one, "blockhash", Value::str(found.block.to_hex()));
            let confirmations = i64::from(height) - i64::from(found.height) + 1;
            put(&mut one, "confirmations", Value::int(confirmations));
            let _ = list.push(one);
        }
        put(&mut result, "unspents", list);
        put(&mut result, "total_amount", value_from_amount(total));
        Ok(result)
    }

    /// `FindScriptPubKey`, over the blocks from the tip to the one above the first, whose coinbase is not in Core's set
    /// either (`core:src/validation.cpp:2336-2342`). `false` when the scan was aborted.
    fn find_unspent(
        &self,
        tip: BlockHash,
        height: u32,
        needles: &HashMap<Script, SecretString>,
        unspent: &mut Unspent,
    ) -> Result<bool, RpcError> {
        let mut spent = HashSet::new();
        let mut next = tip;
        for (done, at) in (0u32..).zip((1..=height).rev()) {
            // Core comes to its interruption point and looks at the flag once in 8192 coins.
            self.interruption_point()?;
            if self.scans.should_abort() {
                return Ok(false);
            }
            self.scans.note_progress(done, height);
            let block = self.chain.raw_block(&next).map_err(query_error)?;
            unspent
                .take(&block, at, &mut spent, needles)
                .ok_or_else(|| error(RpcErrorCode::InternalError, "Can't read block from disk"))?;
            next = block.prev();
        }
        self.scans.note_progress(height, height);
        // The heights were counted from what the node said of the tip.
        if self.chain.hash_at(0).map_err(query_error)? != Some(next) {
            return Err(error(
                RpcErrorCode::InternalError,
                "The chain does not go back to its first block",
            ));
        }
        Ok(true)
    }
}
