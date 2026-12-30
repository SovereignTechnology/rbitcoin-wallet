//! `CWallet` (`core:src/wallet/wallet.h`, `core:src/wallet/wallet.cpp`).
//!
//! # Locks
//!
//! [`Wallet::lock`] is `cs_wallet`. Core's is recursive; ours is not, so the functions that work under it are methods of
//! [`State`], which a caller has only with the lock in hand, and they get the [`Storage`] beside it: the file, the master
//! keys, and what a key manager asks of its wallet. No function under the lock takes it again.
//!
//! The order is Core's: [`Wallet::unlock_mutex`] (`m_unlock_mutex`), [`Wallet::relock_mutex`] (`m_relock_mutex`),
//! `cs_wallet`, a key manager's own, the file. The chain is asked with `cs_wallet` held (see [`crate::chain`]).
//!
//! What Core keeps in atomics is in [`Shared`] and needs no lock: the flags, the birth time, the time of the last block,
//! and the state of a scan.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rbw_descriptor::OutputType;
use rbw_keys::transaction::OutPoint;
use rbw_keys::{AddressParams, Destination, Script, SecretBytes, Transaction, TxOut, Txid};
use rbw_walletdb::error::DatabaseError;
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::log::Log;
use rbw_walletdb::rails::OpenWallet;
use rbw_walletdb::records::{DescriptorId, Locator, MasterKey};
use rbw_walletdb::sqlite::Database;
use rbw_walletdb::wallet_batch::WalletBatch;
use rbw_walletdb::wallet_tx::BlockHash;

use crate::chain::{Chain, Host, TIMESTAMP_WINDOW};
use crate::error::WalletError;
use crate::transaction::{TxState, WalletTx};

pub mod book;
mod commit;
mod create;
mod crypt;
mod export;
pub mod keys;
mod options;
mod restore;
pub mod scan;
mod sign;
mod signer;
mod sync;
mod txs;

pub use commit::{CommitDetails, ReserveDestination};
pub use create::{CreateOptions, Failure, FileOptions, Status};
pub use keys::{HdKeyFilter, Manager};
pub use options::{Options, WalletArgs, fee_rate_string, format_money, parse_money};
pub use scan::{RescanReserver, ScanResult, ScanStatus};
pub use sign::{FillError, Filled};
pub use txs::{SpendType, UpdateTx, Watched};

/// `COINBASE_MATURITY` (`core:src/consensus/consensus.h:19`).
pub const COINBASE_MATURITY: i32 = 100;

/// `TRUC_VERSION` (`core:src/policy/truc_policy.h:20`).
pub const TRUC_VERSION: u32 = 3;

/// `MUTABLE_WALLET_FLAGS` (`core:src/wallet/wallet.h`): the flags `setwalletflag` changes.
pub const MUTABLE_WALLET_FLAGS: u64 = WalletFlags::AVOID_REUSE;

/// What a wallet is made with, for as long as it is loaded.
pub struct Environment {
    /// `GetName()`: the bytes the client sent.
    pub name: Vec<u8>,
    /// The chain.
    pub chain: Arc<dyn Chain>,
    /// The process.
    pub host: Arc<dyn Host>,
    /// The log.
    pub log: Log,
    /// The addresses of the chain.
    pub params: &'static AddressParams,
    /// What `-keypool` and the other options say.
    pub args: WalletArgs,
    /// Where copies of the file are kept (`spec/05` WF-170).
    pub copies_dir: Option<PathBuf>,
}

/// What no lock guards.
pub struct Shared {
    env: Environment,
    flags: AtomicU64,
    birth_time: AtomicI64,
    best_block_time: AtomicI64,
    broadcast: AtomicBool,
    abort_rescan: AtomicBool,
    scanning: AtomicBool,
    scanning_with_passphrase: AtomicBool,
    scanning_start: AtomicU64,
    scanning_progress: AtomicU64,
    /// Blocks younger than the wallet's birth that were skipped for being older than birth minus the window.
    skipped_old_blocks: AtomicU64,
}

impl Deref for Shared {
    type Target = Environment;

    fn deref(&self) -> &Environment {
        &self.env
    }
}

impl Shared {
    /// `LogName` (`core:src/wallet/wallet.h`).
    pub fn log_name(&self) -> String {
        if self.name.is_empty() {
            "default wallet".to_owned()
        } else {
            String::from_utf8_lossy(&self.name).into_owned()
        }
    }

    /// `WalletLogPrintf`.
    pub fn wallet_log(&self, text: impl fmt::Display) {
        self.log.info(format!("[{}] {text}", self.log_name()));
    }

    /// `WalletLogPrintf` of a line that has a descriptor or an address in it, as Core's has (SE-001, SE-002).
    pub fn wallet_log_private(&self, text: impl fmt::Display) {
        self.log.private(format!("[{}] {text}", self.log_name()));
    }

    /// `IsWalletFlagSet`.
    pub fn is_flag_set(&self, flag: u64) -> bool {
        self.flags.load(Ordering::SeqCst) & flag != 0
    }

    /// `GetWalletFlags`.
    pub fn flags(&self) -> u64 {
        self.flags.load(Ordering::SeqCst)
    }

    /// `GetBirthTime`.
    pub fn birth_time(&self) -> i64 {
        self.birth_time.load(Ordering::SeqCst)
    }

    /// `MaybeUpdateBirthTime` (`core:src/wallet/wallet.cpp:1841-1847`).
    pub fn maybe_update_birth_time(&self, time: i64) {
        self.birth_time.fetch_min(time, Ordering::SeqCst);
    }

    /// Whether a block is from before the wallet's birth, so that the wallet does not look into it
    /// (`core:src/wallet/wallet.cpp:1582-1584`). `chain_time_max` is the greatest time among the block and its
    /// ancestors.
    pub fn passes_over(&self, chain_time_max: i64) -> bool {
        chain_time_max < self.birth_time().saturating_sub(TIMESTAMP_WINDOW * 2)
    }

    /// `GetBroadcastTransactions`.
    pub fn broadcasts(&self) -> bool {
        self.broadcast.load(Ordering::SeqCst)
    }

    /// `SetBroadcastTransactions`.
    pub fn set_broadcast(&self, broadcast: bool) {
        self.broadcast.store(broadcast, Ordering::SeqCst);
    }

    /// `updatedBlockTip` (`core:src/wallet/wallet.cpp:1646-1649`).
    pub fn updated_block_tip(&self) {
        self.best_block_time
            .store(self.host.time(), Ordering::SeqCst);
    }
}

#[cfg(test)]
thread_local! {
    /// [`Storage::run_within_txn`] cannot commit in this thread, as when the disk is full.
    pub(crate) static COMMIT_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// No master key can be written in this thread.
    pub(crate) static MASTER_KEY_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// How many times [`Storage::rewrite`] still works in this thread, when that is limited.
    pub(crate) static REWRITES_LEFT: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// The wallet file: through the rails, or in memory.
#[derive(Debug)]
pub enum Store {
    /// A file.
    File(Box<OpenWallet>),
    /// In memory.
    Memory(Box<Database>),
}

impl Store {
    /// The database.
    pub fn database(&self) -> &Database {
        match self {
            Self::File(open) => open.database(),
            Self::Memory(database) => database,
        }
    }
}

/// The file and what a key manager asks of its wallet: the part of `CWallet` that is `WalletStorage`
/// (`core:src/wallet/scriptpubkeyman.h:40-58`). It is guarded by `cs_wallet`.
pub struct Storage {
    shared: Arc<Shared>,
    store: Store,
    /// `vMasterKey`.
    master_key: RefCell<SecretBytes>,
    /// `mapMasterKeys`.
    master_keys: RefCell<BTreeMap<u32, MasterKey>>,
    /// `m_cached_spks`.
    cached_spks: RefCell<HashMap<Script, Vec<DescriptorId>>>,
    /// The managers whose `NotifyFirstKeyTimeChanged` the wallet listens to (`core:src/wallet/wallet.cpp:3613-3623`).
    connected: RefCell<BTreeSet<DescriptorId>>,
}

impl Deref for Storage {
    type Target = Shared;

    fn deref(&self) -> &Shared {
        &self.shared
    }
}

impl Storage {
    /// What no lock guards.
    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// `GetDatabase`.
    pub fn database(&self) -> &Database {
        self.store.database()
    }

    /// `Rewrite`: the file without anything that was deleted. Whether that was possible.
    pub fn rewrite(&self) -> bool {
        #[cfg(test)]
        if let Some(left) = REWRITES_LEFT.get() {
            let Some(left) = left.checked_sub(1) else {
                return false;
            };
            REWRITES_LEFT.set(Some(left));
        }
        self.database().rewrite()
    }

    /// Writes down that the copies of the file from before it was opened go with this master key, which the file is to get now
    /// (`spec/05` WF-170). Whether that was possible.
    fn copies_go_with(&self, key: &MasterKey) -> bool {
        match &self.store {
            Store::File(open) => open.copies_go_with(key).is_ok(),
            Store::Memory(_) => true,
        }
    }

    /// Whether some were to go before and are still there.
    fn owes_deletion(&self) -> bool {
        matches!(&self.store, Store::File(open) if open.owes_deletion())
    }

    /// The file has that master key now: the copies have keys that are not encrypted, or under the old passphrase.
    fn delete_copies(&self) {
        if let Store::File(open) = &self.store {
            self.tell_of_copies(open.delete_copies());
        }
    }

    /// The same, after a process that died between the two.
    fn finish_deletion(&self) {
        if let Store::File(open) = &self.store {
            self.tell_of_copies(open.finish_deletion(self.master_keys.borrow().values()));
        }
    }

    fn tell_of_copies(&self, deleted: Result<(), DatabaseError>) {
        if deleted.is_err() {
            self.log
                .warning("Copies of the wallet from before it was encrypted could not be deleted");
        }
    }

    /// `WalletBatch batch(GetDatabase())`. Core throws when it cannot be made.
    pub fn batch(&self) -> Result<WalletBatch<'_>, WalletError> {
        WalletBatch::new(self.database()).map_err(|error| WalletError::Exception(error.text))
    }

    /// Writes a master key in the place of the one that the file has. Whether that was possible.
    fn write_master_key(&self, id: u32, key: &MasterKey) -> bool {
        #[cfg(test)]
        if MASTER_KEY_FAILS.get() {
            return false;
        }
        self.batch()
            .is_ok_and(|mut batch| batch.write_master_key(id, key).is_ok())
    }

    /// `RunWithinTxn` (`core:src/wallet/walletdb.cpp:1228-1255`): whether `func` answered true and the transaction was committed.
    pub fn run_within_txn(
        &self,
        func: impl FnOnce(&mut WalletBatch<'_>) -> Result<bool, WalletError>,
    ) -> Result<bool, WalletError> {
        let mut batch = self.batch()?;
        if batch.txn_begin().is_err() {
            return Ok(false);
        }
        match func(&mut batch) {
            #[cfg(test)]
            Ok(true) if COMMIT_FAILS.get() => Ok(false),
            Ok(true) => Ok(batch.txn_commit().is_ok()),
            other => {
                let _ = batch.txn_abort();
                other
            }
        }
    }

    /// `IsMine(CScript)` (`core:src/wallet/wallet.cpp:1685-1701`). Core asks the managers the cache names, and assumes one of them says yes.
    pub fn is_mine(&self, script: &Script) -> bool {
        self.cached_spks.borrow().contains_key(script)
    }

    /// `IsMine(CTxDestination)`.
    pub fn is_mine_destination(&self, destination: &Destination) -> bool {
        self.is_mine(&rbw_keys::script_for_destination(destination))
    }

    /// `IsMine(CTransaction)`.
    pub fn is_mine_tx(&self, tx: &Transaction) -> bool {
        tx.outputs
            .iter()
            .any(|out| self.is_mine(&out.script_pub_key))
    }

    /// `CacheNewScriptPubKeys` (`core:src/wallet/wallet.cpp:4560-4565`).
    pub fn cache_new_script_pub_keys<'a>(
        &self,
        scripts: impl IntoIterator<Item = &'a Script>,
        manager: DescriptorId,
    ) {
        let mut cache = self.cached_spks.borrow_mut();
        for script in scripts {
            cache.entry(script.clone()).or_default().push(manager);
        }
    }

    /// `SetWalletFlagWithDB` (`core:src/wallet/wallet.cpp:1776-1782`).
    pub fn set_flag(&self, batch: &mut WalletBatch<'_>, flags: u64) -> Result<(), WalletError> {
        let now = self.flags.fetch_or(flags, Ordering::SeqCst) | flags;
        write_flags(batch, now, "SetWalletFlagWithDB")
    }

    /// `UnsetWalletFlagWithDB` (`core:src/wallet/wallet.cpp:1790-1796`).
    pub fn unset_flag(&self, batch: &mut WalletBatch<'_>, flag: u64) -> Result<(), WalletError> {
        let now = self.flags.fetch_and(!flag, Ordering::SeqCst) & !flag;
        write_flags(batch, now, "UnsetWalletFlagWithDB")
    }

    /// `InitWalletFlags` (`core:src/wallet/wallet.cpp:1820-1834`). Core asserts that the flags are known and that there are none yet.
    pub(crate) fn init_flags(
        &self,
        batch: &mut WalletBatch<'_>,
        flags: u64,
    ) -> Result<(), WalletError> {
        let Ok(known) = WalletFlags::load(flags) else {
            return Err(WalletError::internal(
                "The flags of a new wallet are not known",
            ));
        };
        if self.flags() != 0 {
            return Err(WalletError::internal("The new wallet has flags already"));
        }
        batch
            .write_wallet_flags(known)
            .map_err(|_| flags_failed("InitWalletFlags"))?;
        self.load_flags(known);
        Ok(())
    }

    /// `LoadWalletFlags`, of flags that were found known.
    pub(crate) fn load_flags(&self, flags: WalletFlags) {
        self.flags.store(flags.bits(), Ordering::SeqCst);
    }

    /// `HasEncryptionKeys`.
    pub fn has_encryption_keys(&self) -> bool {
        !self.master_keys.borrow().is_empty()
    }

    /// `IsLocked` (`core:src/wallet/wallet.cpp:3412-3419`).
    pub fn is_locked(&self) -> bool {
        self.has_encryption_keys() && self.master_key.borrow().expose().is_empty()
    }

    /// `EncodeDestination`.
    pub fn encode(&self, destination: &Destination) -> String {
        rbw_keys::key_io::encode_destination(destination, self.params)
    }
}

fn flags_failed(function: &str) -> WalletError {
    WalletError::Exception(format!("{function}: writing wallet flags failed"))
}

fn write_flags(batch: &mut WalletBatch<'_>, flags: u64, function: &str) -> Result<(), WalletError> {
    // Flags Core does not know, but tolerates, stay.
    let flags = WalletFlags::load(flags).map_err(|_| flags_failed(function))?;
    batch
        .write_wallet_flags(flags)
        .map_err(|_| flags_failed(function))
}

/// What `cs_wallet` guards of `CWallet`, without the [`Storage`]. `Debug` shows nothing of it.
pub struct State {
    /// `mapWallet`. Core's has no order.
    pub txs: BTreeMap<Txid, WalletTx>,
    /// `wtxOrdered`.
    ordered: BTreeMap<i64, Vec<Txid>>,
    /// `nOrderPosNext`.
    order_pos_next: i64,
    /// `mapTxSpends`.
    tx_spends: BTreeMap<OutPoint, Vec<Txid>>,
    /// `m_txos`. Core's has no order.
    txos: BTreeMap<OutPoint, TxOut>,
    /// `m_address_book`.
    pub address_book: BTreeMap<Destination, book::AddressBookData>,
    /// `m_spk_managers`.
    managers: BTreeMap<DescriptorId, Manager>,
    /// Which of them are `ExternalSignerScriptPubKeyMan`.
    of_signer: BTreeSet<DescriptorId>,
    /// `m_external_spk_managers`.
    external: BTreeMap<OutputType, DescriptorId>,
    /// `m_internal_spk_managers`.
    internal: BTreeMap<OutputType, DescriptorId>,
    /// `m_locked_coins`, and whether they are in the file.
    locked_coins: BTreeMap<OutPoint, bool>,
    /// `m_last_block_processed`.
    last_block_processed: BlockHash,
    /// `m_last_block_processed_height`.
    last_block_processed_height: i32,
    /// The file's record of the best block is not that of the block the wallet stands at, because the node did not answer. The
    /// next block writes it, whatever is in that one.
    pub(crate) best_block_is_due: bool,
    /// Blocks that an import has not read yet (`spec/04` CS-012).
    unread: Option<Unread>,
    /// `m_next_resend`, in seconds.
    next_resend: i64,
    /// `nRelockTime`.
    pub relock_time: i64,
    /// When the keys are locked again, by the steady clock in milliseconds.
    pub relock_at: Option<u64>,
}

/// The blocks that an import has not read yet.
#[derive(Debug, Clone)]
pub(crate) struct Unread {
    /// The height of the first of them.
    height: i32,
    /// The block before it: a wallet that is loaded with this record reads them.
    before: Locator,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Shared(<redacted>)")
    }
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("State(<redacted>)")
    }
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Storage(<redacted>)")
    }
}

/// What the lock guards.
#[derive(Debug)]
pub struct Locked {
    /// The file and the keys to it.
    pub storage: Storage,
    /// The rest.
    pub state: State,
}

/// `cs_wallet`, held.
#[derive(Debug)]
pub struct Guard<'a>(MutexGuard<'a, Locked>);

impl Deref for Guard<'_> {
    type Target = Locked;

    fn deref(&self) -> &Locked {
        &self.0
    }
}

impl DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut Locked {
        &mut self.0
    }
}

impl Locked {
    /// The storage, and the state to change.
    pub fn split(&mut self) -> (&Storage, &mut State) {
        (&self.storage, &mut self.state)
    }
}

/// A loaded wallet: `CWallet`. `Debug` shows nothing of it.
pub struct Wallet {
    shared: Arc<Shared>,
    /// `m_unlock_mutex`: one `walletpassphrase` at a time.
    pub unlock_mutex: Mutex<()>,
    /// `m_relock_mutex`.
    pub relock_mutex: Mutex<()>,
    cs_wallet: Mutex<Locked>,
}

impl fmt::Debug for Wallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Wallet(<redacted>)")
    }
}

impl Deref for Wallet {
    type Target = Shared;

    fn deref(&self) -> &Shared {
        &self.shared
    }
}

impl Wallet {
    /// `CWallet(chain, name, database)`: no flags, no keys, nothing loaded.
    pub(crate) fn new(env: Environment, store: Store) -> Self {
        let broadcast = env.args.broadcast;
        let next_resend = sync::default_next_resend(env.host.as_ref());
        let shared = Arc::new(Shared {
            env,
            flags: AtomicU64::new(0),
            birth_time: AtomicI64::new(i64::MAX),
            best_block_time: AtomicI64::new(0),
            broadcast: AtomicBool::new(broadcast),
            abort_rescan: AtomicBool::new(false),
            scanning: AtomicBool::new(false),
            scanning_with_passphrase: AtomicBool::new(false),
            scanning_start: AtomicU64::new(0),
            scanning_progress: AtomicU64::new(0),
            skipped_old_blocks: AtomicU64::new(0),
        });
        let storage = Storage {
            shared: Arc::clone(&shared),
            store,
            master_key: RefCell::new(SecretBytes::new(Vec::new())),
            master_keys: RefCell::default(),
            cached_spks: RefCell::default(),
            connected: RefCell::default(),
        };
        let state = State {
            txs: BTreeMap::new(),
            ordered: BTreeMap::new(),
            order_pos_next: 0,
            tx_spends: BTreeMap::new(),
            txos: BTreeMap::new(),
            address_book: BTreeMap::new(),
            managers: BTreeMap::new(),
            of_signer: BTreeSet::new(),
            external: BTreeMap::new(),
            internal: BTreeMap::new(),
            locked_coins: BTreeMap::new(),
            last_block_processed: BlockHash::ZERO,
            last_block_processed_height: -1,
            best_block_is_due: false,
            unread: None,
            next_resend,
            relock_time: 0,
            relock_at: None,
        };
        Self {
            shared,
            unlock_mutex: Mutex::new(()),
            relock_mutex: Mutex::new(()),
            cs_wallet: Mutex::new(Locked { storage, state }),
        }
    }

    /// What no lock guards.
    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// `LOCK(cs_wallet)`. A thread that panicked with it does not keep it.
    pub fn lock(&self) -> Guard<'_> {
        Guard(
            self.cs_wallet
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// What the lock guards, of a wallet that nobody else has.
    pub(crate) fn into_locked(self) -> Locked {
        self.cs_wallet
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    /// `GetLastBlockHeight` (`core:src/wallet/wallet.h`). Core asserts that it is known: -1 is not.
    pub fn last_block_height(&self) -> i32 {
        self.last_block_processed_height
    }

    /// `GetLastBlockHash`.
    pub fn last_block_hash(&self) -> BlockHash {
        self.last_block_processed
    }

    /// `SetLastBlockProcessedInMem` (`core:src/wallet/wallet.cpp:679-685`).
    pub fn set_last_block_processed_in_mem(&mut self, height: i32, hash: BlockHash) {
        self.last_block_processed = hash;
        self.last_block_processed_height = height;
    }

    /// `SetLastBlockProcessed` (`core:src/wallet/wallet.cpp:687-693`).
    pub fn set_last_block_processed(
        &mut self,
        st: &Storage,
        height: i32,
        hash: BlockHash,
    ) -> Result<(), WalletError> {
        self.set_last_block_processed_in_mem(height, hash);
        match self.write_best_block(st) {
            // Core does not look at this. The next block tries it again.
            Err(WalletError::Database(_)) => {
                self.best_block_is_due = true;
                Ok(())
            }
            other => other,
        }
    }

    /// `WriteBestBlock` (`core:src/wallet/wallet.cpp:4619-4632`). While blocks of an import are unread, the record is that of
    /// the block before them.
    pub fn write_best_block(&self, st: &Storage) -> Result<(), WalletError> {
        #[cfg(test)]
        if crate::transaction::WRITES_FAIL.get() {
            return Err(WalletError::Database("full".to_owned()));
        }
        if let Some(unread) = &self.unread {
            return Ok(st.batch()?.write_best_block(&unread.before)?);
        }
        if self.last_block_processed == BlockHash::ZERO {
            return Ok(());
        }
        if let Some(locator) = st.chain.locator(&self.last_block_processed)?
            && !locator.0.is_empty()
        {
            st.batch()?.write_best_block(&locator)?;
        }
        Ok(())
    }

    /// `GetTxDepthInMainChain` (`core:src/wallet/wallet.cpp:3378-3390`). Core asserts that the height of the state's block is known; here
    /// it is 0 when it is not.
    pub fn depth(&self, tx: &WalletTx) -> i32 {
        depth(tx, self.last_block_processed_height)
    }

    /// `GetTxBlocksToMaturity` (`core:src/wallet/wallet.cpp:3392-3402`). Core asserts that a coinbase is in no conflict.
    pub fn blocks_to_maturity(&self, tx: &WalletTx) -> i32 {
        if !tx.is_coin_base() {
            return 0;
        }
        (COINBASE_MATURITY + 1)
            .saturating_sub(self.depth(tx).max(0))
            .max(0)
    }

    /// `IsTxImmatureCoinBase`.
    pub fn is_immature_coin_base(&self, tx: &WalletTx) -> bool {
        self.blocks_to_maturity(tx) > 0
    }
}

/// [`State::depth`] with the height of the last block that was processed.
fn depth(tx: &WalletTx, last_height: i32) -> i32 {
    let above = |height: i32| last_height.saturating_sub(height).saturating_add(1);
    match tx.state {
        TxState::Confirmed { height, .. } if height >= 0 => above(height),
        TxState::BlockConflicted { height, .. } if height >= 0 => above(height).saturating_neg(),
        _ => 0,
    }
}
