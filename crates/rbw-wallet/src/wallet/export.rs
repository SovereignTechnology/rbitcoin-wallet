//! `core:src/wallet/export.cpp`: the wallet without its private keys, in a file of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rbw_coinselect::FeeRate;
use rbw_descriptor::{FlatSigningProvider, parse};
use rbw_keys::transaction::OutPoint;
use rbw_keys::{SecretString, Transaction, Txid};
use rbw_spkm::{ScriptPubKeyMan, WalletDescriptor};
use rbw_walletdb::dir::{exists, filesystem_error};
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::records::Locator;
use rbw_walletdb::sqlite::{Database, Settings};
use rbw_walletdb::wallet_tx::{BlockHash, TxState};
use rbw_walletdb::{Handed, HandedFile};

use super::create::{Failure, read_best_block};
use super::{Environment, State, Storage, Store, Wallet};
use crate::chain::{
    Ancestry, Chain, ChainError, Coin, CommonAncestor, FeeRateEstimation, FoundBlock,
    PackageLimits, RbfState, TxBroadcast,
};
use crate::error::WalletError;

/// Why there is no file.
enum Stop {
    /// Core's text.
    Core(String),
    Wallet(WalletError),
}

impl From<WalletError> for Stop {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

impl From<&str> for Stop {
    fn from(text: &str) -> Self {
        Self::Core(text.to_owned())
    }
}

impl From<String> for Stop {
    fn from(text: String) -> Self {
        Self::Core(text)
    }
}

/// The file that was made, which goes when nothing comes of it.
struct Made {
    path: PathBuf,
    id: (u64, u64),
}

impl Made {
    /// Core's is an `std::ofstream`, with the mode the umask leaves. This one is its owner's alone, and no link is followed.
    fn new(path: &Path) -> Option<Self> {
        let made = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|file| file.metadata())
            .ok()?;
        Some(Self {
            path: path.to_path_buf(),
            id: (made.dev(), made.ino()),
        })
    }

    fn remove(&self, st: &Storage) {
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|there| (there.dev(), there.ino()) == self.id);
        if ours && let Err(error) = fs::remove_file(&self.path) {
            st.wallet_log(format!(
                "What was begun of an export cannot be removed: {error}"
            ));
        }
    }
}

/// Where the export goes.
enum Target {
    /// The path, which this process made.
    Made(Made),
    /// The file the launcher made for the call. When the call fails the launcher removes it, on the edge's word.
    Handed(HandedFile),
}

impl Wallet {
    /// `ExportWatchOnlyWallet` (`core:src/wallet/export.cpp:47-195`), after the top-up of the RPC. The inner error is Core's text.
    /// `handed` is the file the launcher made at `destination` for the call, or what it found there instead
    /// (`spec/06-security.md` SE-053); without it the path is made here.
    ///
    /// The new wallet is in memory. Core's has no chain, and this one a chain without blocks.
    pub fn export_watch_only(
        &self,
        destination: &Path,
        handed: Option<Handed>,
        settings: Settings,
    ) -> Result<Result<(), String>, WalletError> {
        self.lock_and(|st, state| {
            let _ = state.top_up_key_pool(st, 0)?;
            match export(st, state, (destination, handed), settings) {
                Ok(()) => Ok(Ok(())),
                Err(Stop::Core(text)) => Ok(Err(text)),
                Err(Stop::Wallet(error)) => Err(error),
            }
        })
    }
}

fn export(
    st: &Storage,
    state: &State,
    (destination, handed): (&Path, Option<Handed>),
    settings: Settings,
) -> Result<(), Stop> {
    if destination.as_os_str().is_empty() {
        return Err("Error: Export destination cannot be empty".into());
    }
    let shown = destination.to_string_lossy();
    let status =
        |e: &std::io::Error| WalletError::Exception(filesystem_error("status", e, destination));
    let there = || format!("Error: Export destination '{shown}' already exists");
    let not_made = || format!("Error: Could not create file '{shown}'");
    let target = match handed {
        None => {
            if exists(destination).map_err(|e| status(&e))? {
                return Err(there().into());
            }
            Target::Made(Made::new(destination).ok_or_else(not_made)?)
        }
        Some(Handed::Status(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(there().into());
        }
        Some(Handed::Status(e)) => return Err(status(&e).into()),
        Some(Handed::Open(_)) => return Err(not_made().into()),
        Some(Handed::File(file)) => Target::Handed(file),
    };
    match target {
        Target::Made(made) => {
            let written = write(st, state, destination, None, settings);
            if written.is_err() {
                made.remove(st);
            }
            written
        }
        Target::Handed(file) => write(st, state, destination, Some(file), settings),
    }
}

fn write(
    st: &Storage,
    state: &State,
    destination: &Path,
    file: Option<HandedFile>,
    settings: Settings,
) -> Result<(), Stop> {
    let descriptors = export_descriptors(st, state)?;
    if descriptors.is_empty() {
        return Err("Error: Wallet has no descriptors to export".into());
    }
    let watch_only = watch_only_wallet(st, settings)?;
    let written = watch_only
        .lock_and(|own_st, own| {
            copy_descriptors(descriptors, own_st, own)?;
            copy_records(st, state, own_st, own)
        })
        .and_then(|()| {
            let backed_up = match file {
                None => watch_only.backup(destination)?,
                Some(file) => watch_only.backup_into(file, st.copies_dir.as_deref())?,
            };
            if backed_up {
                Ok(())
            } else {
                Err("Error: Unable to write the exported wallet".into())
            }
        });
    let _ = watch_only.release();
    written
}

/// `WalletDescInfo` (`core:src/wallet/export.h:19-27`), with the managers' own form of a descriptor.
struct Exported {
    text: SecretString,
    descriptor: WalletDescriptor,
    /// Active, and whether for change.
    active: Option<bool>,
}

/// `ExportDescriptors` (`core:src/wallet/export.cpp:18-45`), without private keys.
fn export_descriptors(st: &Storage, state: &State) -> Result<Vec<Exported>, Stop> {
    state
        .all_script_pub_key_mans()
        .into_iter()
        .map(|manager| {
            let id = manager.get_id();
            Ok(Exported {
                text: manager
                    .get_descriptor_string(st, false)
                    .ok_or("Can't get descriptor string.")?,
                descriptor: manager.get_wallet_descriptor(),
                active: state
                    .is_active_script_pub_key_man(&id)
                    .then(|| state.is_internal_script_pub_key_man(&id).unwrap_or(false)),
            })
        })
        .collect()
}

/// The wallet in memory: the flags of this one, and no private keys.
fn watch_only_wallet(st: &Storage, settings: Settings) -> Result<Arc<Wallet>, Stop> {
    let mut name = st.name.clone();
    name.extend_from_slice(b"_watchonly_temp");
    let database = Database::in_memory(settings).map_err(WalletError::from)?;
    let env = Environment {
        name,
        chain: Arc::new(NoChain),
        host: Arc::clone(&st.host),
        log: st.log.clone(),
        params: st.params,
        args: st.args.clone(),
        copies_dir: None,
    };
    let flags = st.flags() | WalletFlags::DISABLE_PRIVATE_KEYS;
    Wallet::create_new(env, Store::Memory(Box::new(database)), flags, false).map_err(|failure| {
        match failure {
            Failure::Refused { text, .. } => {
                let text = text
                    .strip_prefix("Wallet creation failed. ")
                    .unwrap_or(&text);
                Stop::Core(format!(
                    "Error: Failed to create new watchonly wallet. {text}"
                ))
            }
            Failure::Wallet(error) => Stop::Wallet(error),
        }
    })
}

fn copy_descriptors(
    descriptors: Vec<Exported>,
    own_st: &Storage,
    own: &mut State,
) -> Result<(), Stop> {
    for one in descriptors {
        let from = &one.descriptor;
        let mut keys = FlatSigningProvider::new();
        let parsed = parse(one.text.expose(), own_st.params, &mut keys, true).unwrap_or_default();
        let Ok([descriptor]) = <[_; 1]>::try_from(parsed) else {
            return Err(WalletError::internal("What is exported is not one descriptor").into());
        };
        if !keys.keys.is_empty() {
            return Err(WalletError::internal("A private key was to be exported").into());
        }
        let (start, end) = if from.descriptor().is_range() {
            (from.start(), from.end())
        } else {
            (0, 0)
        };
        let mut copy = WalletDescriptor::new(
            Arc::new(descriptor),
            from.creation_time,
            start,
            end,
            from.next(),
        );
        // The private key is needed to expand it, or this.
        if !copy.descriptor().can_self_expand() {
            copy.cache = from.cache.clone();
        }
        let manager = own.add_wallet_descriptor(own_st, &copy, &keys, b"", false)??;
        if let Some(internal) = one.active {
            let output_type = copy
                .descriptor()
                .output_type()
                .ok_or(WalletError::Internal("An active descriptor has no type"))?;
            own.add_active_script_pub_key_man(own_st, manager.get_id(), output_type, internal)?;
        }
    }
    Ok(())
}

/// Everything else. A write that fails is the commit's error; Core looks at few of them.
///
/// The locked coins come after the transactions. In Core they come before, a transaction that spends one unlocks it, and the
/// write of that waits for the transaction of the database its own caller holds.
fn copy_records(
    st: &Storage,
    state: &State,
    own_st: &Storage,
    own: &mut State,
) -> Result<(), Stop> {
    const NOT_WRITTEN: &str = "Error: cannot commit db transaction for watchonly wallet export";
    for (txid, tx) in &state.txs {
        // As it would be read from the file.
        let mut stored = tx.stored().clone();
        let (block, index) = stored.state.stored();
        stored.state = TxState::from_stored(block, index);
        if !own.load_to_wallet(own_st, stored.into())? {
            return Err(format!("Error: Could not add tx {txid} to watchonly wallet").into());
        }
    }
    for (coin, persistent) in &state.locked_coins {
        if *persistent && !own.lock_coin(own_st, *coin, true)? {
            return Err(NOT_WRITTEN.into());
        }
    }

    let mut batch = own_st.batch()?;
    if batch.txn_begin().is_err() {
        return Err(format!(
            "Error: database transaction cannot be executed for new watchonly wallet {}",
            String::from_utf8_lossy(&own_st.name)
        )
        .into());
    }
    let mut written = batch.write_order_pos_next(state.order_pos_next).is_ok();
    // So that nothing is scanned when it is loaded.
    let locator =
        read_best_block(st)?.ok_or("Error: Unable to read wallet's best block locator record")?;
    batch
        .write_best_block(&locator)
        .map_err(|_| "Error: Unable to write watchonly wallet best block locator record")?;
    for tx in own.txs.values() {
        written &= batch.write_full_tx(tx).is_ok();
    }
    for (destination, entry) in &state.address_book {
        let address = st.encode(destination);
        if let Some(purpose) = entry.purpose {
            written &= batch.write_purpose(&address, purpose).is_ok();
        }
        if let Some(label) = &entry.label {
            written &= batch.write_name(&address, label).is_ok();
        }
        for (id, request) in &entry.receive_requests {
            written &= std::str::from_utf8(id).is_ok_and(|id| {
                batch
                    .write_address_receive_request(&address, id, request)
                    .is_ok()
            });
        }
        if entry.previously_spent {
            written &= batch.write_address_previously_spent(&address, true).is_ok();
        }
    }
    if !written || batch.txn_commit().is_err() {
        return Err(NOT_WRITTEN.into());
    }
    Ok(())
}

/// The chain of the wallet in memory: no block, and no answer to what Core would have to have a chain for.
struct NoChain;

fn none<T>() -> Result<T, ChainError> {
    Err(ChainError::Away("This wallet has no chain".to_owned()))
}

impl Chain for NoChain {
    fn height(&self) -> Result<Option<i32>, ChainError> {
        Ok(None)
    }

    fn block_hash(&self, _: i32) -> Result<Option<BlockHash>, ChainError> {
        none()
    }

    fn have_block_on_disk(&self, _: i32) -> Result<bool, ChainError> {
        none()
    }

    fn find_locator_fork(&self, _: &Locator) -> Result<Option<i32>, ChainError> {
        none()
    }

    fn has_block_filter_index(&self) -> Result<bool, ChainError> {
        none()
    }

    fn block_filter_matches_any(
        &self,
        _: &BlockHash,
        _: &BTreeSet<Vec<u8>>,
    ) -> Result<Option<bool>, ChainError> {
        none()
    }

    fn find_block(&self, _: &BlockHash) -> Result<Option<FoundBlock>, ChainError> {
        none()
    }

    fn locator(&self, _: &BlockHash) -> Result<Option<Locator>, ChainError> {
        none()
    }

    fn block(&self, _: &BlockHash) -> Result<Option<Vec<Transaction>>, ChainError> {
        none()
    }

    fn find_first_block_with_time_and_height(
        &self,
        _: i64,
        _: i32,
    ) -> Result<Option<FoundBlock>, ChainError> {
        none()
    }

    fn find_ancestor_by_height(
        &self,
        _: &BlockHash,
        _: i32,
    ) -> Result<Option<FoundBlock>, ChainError> {
        none()
    }

    fn find_ancestor_by_hash(
        &self,
        _: &BlockHash,
        _: &BlockHash,
    ) -> Result<Option<FoundBlock>, ChainError> {
        none()
    }

    fn find_common_ancestor(
        &self,
        _: &BlockHash,
        _: &BlockHash,
    ) -> Result<CommonAncestor, ChainError> {
        none()
    }

    fn find_coins(&self, _: &[OutPoint]) -> Result<Vec<Option<Coin>>, ChainError> {
        none()
    }

    fn find_transactions(&self, _: &[Txid]) -> Result<Vec<Option<Transaction>>, ChainError> {
        none()
    }

    fn guess_verification_progress(&self, _: &BlockHash) -> Result<f64, ChainError> {
        none()
    }

    fn has_blocks(&self, _: &BlockHash, _: i32, _: Option<i32>) -> Result<bool, ChainError> {
        none()
    }

    fn is_rbf_opt_in(&self, _: &Transaction) -> Result<RbfState, ChainError> {
        none()
    }

    fn is_in_mempool(&self, _: &Txid) -> Result<bool, ChainError> {
        none()
    }

    fn has_descendants_in_mempool(&self, _: &Txid) -> Result<bool, ChainError> {
        none()
    }

    fn broadcast_transaction(
        &self,
        _: &Transaction,
        _: i64,
        _: TxBroadcast,
    ) -> Result<Result<(), String>, ChainError> {
        none()
    }

    fn transaction_ancestry(&self, _: &Txid) -> Result<Ancestry, ChainError> {
        none()
    }

    fn individual_bump_fees(
        &self,
        _: &[OutPoint],
        _: FeeRate,
    ) -> Result<BTreeMap<OutPoint, i64>, ChainError> {
        none()
    }

    fn combined_bump_fee(&self, _: &[OutPoint], _: FeeRate) -> Result<Option<i64>, ChainError> {
        none()
    }

    fn package_limits(&self) -> Result<PackageLimits, ChainError> {
        none()
    }

    fn check_chain_limits(&self, _: &Transaction) -> Result<Result<(), String>, ChainError> {
        none()
    }

    fn fee_rate_estimate(&self, _: u32, _: bool) -> Result<Option<FeeRateEstimation>, ChainError> {
        none()
    }

    fn maximum_fee_estimation_target_blocks(&self) -> Result<u32, ChainError> {
        none()
    }

    fn mempool_min_fee(&self) -> Result<i64, ChainError> {
        none()
    }

    fn relay_min_fee(&self) -> Result<i64, ChainError> {
        none()
    }

    fn relay_incremental_fee(&self) -> Result<i64, ChainError> {
        none()
    }

    fn relay_dust_fee(&self) -> Result<i64, ChainError> {
        none()
    }

    fn have_pruned(&self) -> Result<bool, ChainError> {
        none()
    }

    fn prune_height(&self) -> Result<Option<i32>, ChainError> {
        none()
    }

    fn is_ready_to_broadcast(&self) -> Result<bool, ChainError> {
        none()
    }

    fn is_initial_block_download(&self) -> Result<bool, ChainError> {
        none()
    }

    fn shutdown_requested(&self) -> bool {
        false
    }

    fn init_message(&self, _: &str) {}

    fn handle_notifications(&self, _: &Arc<Wallet>) -> Result<(), ChainError> {
        Ok(())
    }

    fn stop_notifications(&self) {}

    fn wait_for_notifications_if_tip_changed(&self, _: &BlockHash) -> Result<(), ChainError> {
        none()
    }

    fn request_mempool_transactions(
        &self,
        _: &mut dyn FnMut(&Transaction) -> bool,
    ) -> Result<(), ChainError> {
        none()
    }
}
