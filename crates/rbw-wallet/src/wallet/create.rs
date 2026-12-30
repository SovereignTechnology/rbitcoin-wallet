//! Making, loading and closing a wallet (`core:src/wallet/wallet.cpp`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rbw_ipc::{WalletPlace, WalletStatus};
use rbw_keys::{AddressParams, Destination, Script, SecretBytes, key_io};
use rbw_spkm::{FOREIGN_POSITIONS, LoadCheck, ScriptPubKeyMan, SpkmError, WalletStorage};
use rbw_walletdb::HandedFile;
use rbw_walletdb::dir::DatabaseOptions;
use rbw_walletdb::error::{DatabaseError, DatabaseStatus, DbErrors, LoadMessage, Rail};
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::load::{
    CLIENT_VERSION, DestData, LoadOptions, LoadedWallet, load_wallet,
    remove_extraneous_master_keys, reorder_transactions, write_version,
};
use rbw_walletdb::log::{Log, LogLine};
use rbw_walletdb::network::MessageStart;
use rbw_walletdb::rails::{Audit, Rails, backup_scratch, make_database};
use rbw_walletdb::records::Locator;
use rbw_walletdb::sqlite::Settings;
use rbw_walletdb::wallet_tx::BlockHash;

use super::keys::output_type;
use super::scan::{Access, RescanReserver, ScanStatus, scan_for_wallet_transactions};
use super::{Environment, Locked, Options, State, Storage, Store, Wallet, WalletArgs};
use crate::chain::{Chain, TIMESTAMP_WINDOW, TxBroadcast};
use crate::error::WalletError;
use crate::transaction::{WalletTx, update_stored_state};

/// `DatabaseStatus` (`core:src/wallet/db.h:180-194`) without `SUCCESS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `FAILED_BAD_PATH`.
    BadPath,
    /// `FAILED_BAD_FORMAT`.
    BadFormat,
    /// `FAILED_LEGACY_DISABLED`.
    LegacyDisabled,
    /// `FAILED_ALREADY_LOADED`.
    AlreadyLoaded,
    /// `FAILED_ALREADY_EXISTS`.
    AlreadyExists,
    /// `FAILED_NOT_FOUND`.
    NotFound,
    /// `FAILED_CREATE`.
    Create,
    /// `FAILED_LOAD`.
    Load,
    /// `FAILED_VERIFY`.
    Verify,
    /// `FAILED_ENCRYPT`.
    Encrypt,
    /// `FAILED_INVALID_BACKUP_FILE`.
    InvalidBackupFile,
    /// `FAILED_NEW_UNNAMED`.
    NewUnnamed,
}

impl From<DatabaseStatus> for Status {
    fn from(status: DatabaseStatus) -> Self {
        match status {
            DatabaseStatus::FailedBadPath => Self::BadPath,
            DatabaseStatus::FailedBadFormat => Self::BadFormat,
            DatabaseStatus::FailedLegacyDisabled => Self::LegacyDisabled,
            DatabaseStatus::FailedAlreadyLoaded => Self::AlreadyLoaded,
            DatabaseStatus::FailedAlreadyExists => Self::AlreadyExists,
            DatabaseStatus::FailedNotFound => Self::NotFound,
            DatabaseStatus::FailedCreate => Self::Create,
            DatabaseStatus::FailedLoad => Self::Load,
            DatabaseStatus::FailedVerify => Self::Verify,
            DatabaseStatus::FailedEncrypt => Self::Encrypt,
            DatabaseStatus::FailedInvalidBackupFile => Self::InvalidBackupFile,
            DatabaseStatus::FailedNewUnnamed => Self::NewUnnamed,
        }
    }
}

impl From<WalletStatus> for Status {
    fn from(status: WalletStatus) -> Self {
        match status {
            WalletStatus::BadPath => Self::BadPath,
            WalletStatus::BadFormat => Self::BadFormat,
            WalletStatus::LegacyDisabled => Self::LegacyDisabled,
            WalletStatus::AlreadyLoaded => Self::AlreadyLoaded,
            WalletStatus::AlreadyExists => Self::AlreadyExists,
            WalletStatus::NotFound => Self::NotFound,
            WalletStatus::Load => Self::Load,
        }
    }
}

/// Why there is no wallet.
#[derive(Clone, PartialEq, Eq)]
pub enum Failure {
    /// Core's status and text.
    Refused {
        /// The status.
        status: Status,
        /// The text.
        text: String,
    },
    /// Something else.
    Wallet(WalletError),
}

impl std::fmt::Debug for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { status, .. } => write!(f, "Refused({status:?})"),
            Self::Wallet(error) => write!(f, "Wallet({error:?})"),
        }
    }
}

impl<E: Into<WalletError>> From<E> for Failure {
    fn from(error: E) -> Self {
        Self::Wallet(error.into())
    }
}

pub(super) fn refused(status: Status, text: impl Into<String>) -> Failure {
    Failure::Refused {
        status,
        text: text.into(),
    }
}

fn creation_failed(text: String) -> Failure {
    refused(Status::Create, format!("Wallet creation failed. {text}"))
}

/// Why a wallet with private keys is not loaded on the main chain (`spec/06` SE-082).
pub(crate) const MAIN_KEYS_REFUSED: &str = "The wallet holds private keys, and this experimental version opens none on the main chain. A watch-only wallet can be loaded.";

fn load_failed(text: impl Into<String>) -> Failure {
    refused(Status::Load, text)
}

/// `catch (const std::runtime_error& e)` (`core:src/wallet/wallet.cpp:311-315`).
fn caught(failure: Failure) -> Failure {
    match failure {
        Failure::Wallet(WalletError::Exception(text) | WalletError::Database(text)) => {
            load_failed(text)
        }
        other => other,
    }
}

/// The file could not be opened.
struct FileError {
    status: Status,
    text: String,
    /// Core's text has nothing before it: it is not of `MakeWalletDatabase`.
    bare: bool,
}

impl From<FileError> for Failure {
    fn from(error: FileError) -> Self {
        let FileError { status, text, bare } = error;
        if bare {
            refused(status, text)
        } else {
            refused(status, format!("Wallet file verification failed. {text}"))
        }
    }
}

/// Where the opening of a wallet failed.
enum OpenError {
    File(FileError),
    /// After the file was open, or in the audit of its copy, which loads the records as Core does once the file is
    /// open. What is refused has no text before it.
    Loading(Failure),
}

/// Why there is no file.
struct NoFile {
    error: FileError,
    /// The records of the copy do not load (`spec/05` WF-170). Core finds the same out in `LoadExisting`, after
    /// `MakeWalletDatabase`.
    records: bool,
}

impl From<NoFile> for OpenError {
    fn from(NoFile { error, records }: NoFile) -> Self {
        if records {
            Self::Loading(refused(Status::Load, error.text))
        } else {
            Self::File(error)
        }
    }
}

/// How the file of the wallet is opened.
#[derive(Debug, Clone)]
pub struct FileOptions {
    /// Where it is, as the launcher found it.
    pub place: WalletPlace,
    /// Where `restorewallet` puts it. `None` in a process that restores nothing.
    pub restore_to: Option<PathBuf>,
    /// The chain it has to be of.
    pub network: MessageStart,
    /// Core's `CLIENT_NAME`.
    pub client_name: String,
    /// Our version, for the sidecar.
    pub version: String,
    /// Where copies go (`spec/05` WF-170).
    pub copies_dir: PathBuf,
    /// Where the sidecars are (WF-172).
    pub state_dir: PathBuf,
    /// `-rbwallownetfs`.
    pub allow_network_fs: bool,
    /// `-rbwforcejournal` names this wallet.
    pub force_journal: bool,
}

impl FileOptions {
    pub(super) fn rails(&self, name: &[u8]) -> Rails {
        Rails {
            wallet_name: String::from_utf8_lossy(name).into_owned(),
            copies_dir: self.copies_dir.clone(),
            state_dir: self.state_dir.clone(),
            version: self.version.clone(),
            allow_network_fs: self.allow_network_fs,
            force_journal: self.force_journal,
        }
    }

    pub(super) fn settings(&self, env: &Environment) -> Settings {
        Settings {
            network: self.network,
            client_name: self.client_name.clone(),
            log: env.log.clone(),
        }
    }

    /// `MakeWalletDatabase` (`core:src/wallet/wallet.cpp:2996-3005`).
    fn make_database(
        &self,
        env: &Environment,
        require_existing: bool,
        audit: Option<Audit<'_>>,
    ) -> Result<Store, NoFile> {
        let folder = match &self.place {
            WalletPlace::Folder(folder) => folder,
            WalletPlace::Refused { status, text } => {
                return Err(NoFile {
                    error: FileError {
                        status: (*status).into(),
                        text: text.clone(),
                        // `loadwallet` and `LoadWallet` say these before they look at a file.
                        bare: matches!(status, WalletStatus::AlreadyLoaded | WalletStatus::Load),
                    },
                    records: false,
                });
            }
        };
        let rails = self.rails(&env.name);
        let settings = self.settings(env);
        let options = DatabaseOptions {
            require_existing,
            require_create: !require_existing,
            ..DatabaseOptions::default()
        };
        make_database(folder, &options, &rails, settings, audit)
            .map(|open| Store::File(Box::new(open)))
            .map_err(|DatabaseError { status, text, rail }| NoFile {
                error: FileError {
                    status: status.into(),
                    text,
                    bare: false,
                },
                records: matches!(rail, Some(Rail::Audit(_))),
            })
    }
}

/// What a new wallet is.
#[derive(Debug, Clone)]
pub struct CreateOptions {
    /// `create_flags`.
    pub flags: u64,
    /// `create_passphrase`, empty for none.
    pub passphrase: SecretBytes,
}

/// A log whose lines begin with the wallet's name, as `WalletLogPrintf` has them.
fn named_log(shared: &super::Shared) -> Log {
    let (name, log) = (shared.log_name(), shared.log.clone());
    Log::new(move |line: LogLine| {
        log.line(LogLine {
            text: format!("[{name}] {}", line.text),
            ..line
        });
    })
}

impl Wallet {
    /// `CreateWallet` (`core:src/wallet/wallet.cpp:387-455`) up to the setting. Core asserts that the flags make a descriptor wallet.
    ///
    /// With private keys it is refused where they are (`spec/10` M1), before anything is made.
    pub fn create(
        mut env: Environment,
        wallet_options: &Options<'_>,
        file: &FileOptions,
        options: &CreateOptions,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<Self>, Failure> {
        if env.name.is_empty() {
            return Err(refused(Status::NewUnnamed, "Wallet name cannot be empty"));
        }
        let has = |flag: u64| options.flags & flag != 0;
        let born_encrypted = !options.passphrase.expose().is_empty();
        if !has(WalletFlags::DESCRIPTORS) {
            return Err(WalletError::internal("Not a descriptor wallet").into());
        }
        if has(WalletFlags::EXTERNAL_SIGNER) && !has(WalletFlags::DISABLE_PRIVATE_KEYS) {
            return Err(refused(
                Status::Create,
                "Private keys must be disabled when using an external signer",
            ));
        }
        if born_encrypted && has(WalletFlags::DISABLE_PRIVATE_KEYS) {
            return Err(refused(
                Status::Create,
                "Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.",
            ));
        }
        if rbw_spkm::private_keys_refused(env.params)
            && !has(WalletFlags::DISABLE_PRIVATE_KEYS)
            && !has(WalletFlags::BLANK)
        {
            return Err(SpkmError::PrivateKeysRefused.into());
        }
        let store = file
            .make_database(&env, false, None)
            .map_err(|NoFile { error, .. }| match error.into() {
                // Core has a status of its own here.
                Failure::Refused { text, .. } => refused(Status::Verify, text),
                failure => failure,
            })?;
        env.chain.init_message("Creating wallet…");
        env.args = WalletArgs::load(wallet_options, env.chain.as_ref(), &env.log, warnings)?
            .map_err(creation_failed)?;
        let wallet = Self::create_new(env, store, options.flags, born_encrypted)?;
        let made = (|| {
            if born_encrypted && !wallet.encrypt(options.passphrase.expose())? {
                return Err(refused(
                    Status::Encrypt,
                    "Error: Wallet created but failed to encrypt.",
                ));
            }
            wallet.lock_and(|st, state| {
                state.log_stats(st);
                state.connect_script_pub_key_man_notifiers(st);
            });
            wallet.post_init_process()?;
            Ok(())
        })();
        wallet.keep_if(made)
    }

    /// `LoadWallet` (`core:src/wallet/wallet.cpp:286-316`, `:374-385`) up to the setting. Core's `runtime_error` is a failure to load with its
    /// text.
    pub fn load(
        env: Environment,
        options: &Options<'_>,
        file: &FileOptions,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<Self>, Failure> {
        Self::open_existing(env, options, file, warnings)
            .map_err(|error| match error {
                OpenError::File(error) => error.into(),
                OpenError::Loading(Failure::Refused { text, .. }) => {
                    refused(Status::Load, format!("Wallet loading failed. {text}"))
                }
                OpenError::Loading(failure) => caught(failure),
            })?
            .start()
    }

    /// The part of `VerifyWallets` and `LoadWallets` that is about one wallet (`core:src/wallet/load.cpp:81-165`). The texts are
    /// `initError`'s.
    pub fn load_at_start(
        env: Environment,
        options: &Options<'_>,
        file: &FileOptions,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<Self>, Failure> {
        Self::open_existing(env, options, file, warnings).map_err(|error| match error {
            OpenError::File(FileError { status, text, .. }) => refused(status, text),
            OpenError::Loading(failure) => caught(failure),
        })
    }

    /// `AddWallet` (`core:src/wallet/wallet.cpp:161-171`) and `postInitProcess`. When it fails the wallet is closed.
    pub fn start(self: Arc<Self>) -> Result<Arc<Self>, Failure> {
        self.lock_and(|st, state| state.connect_script_pub_key_man_notifiers(st));
        let started = self.post_init_process().map_err(Failure::from);
        self.keep_if(started).map_err(caught)
    }

    fn open_existing(
        mut env: Environment,
        wallet_options: &Options<'_>,
        file: &FileOptions,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<Self>, OpenError> {
        // WF-184. The load after it has no such limit: a wallet that we left like this is opened whatever it has.
        let check =
            LoadCheck::new(env.params, env.args.keypool_size).with_at_most(FOREIGN_POSITIONS);
        let options = load_options(&env);
        let audit = Audit {
            options: &options,
            check: &check,
            refuse_keys: rbw_spkm::private_keys_refused(env.params).then_some(MAIN_KEYS_REFUSED),
        };
        let store = file.make_database(&env, true, Some(audit))?;
        drop(check);
        env.chain.init_message("Loading wallet…");
        env.args = match WalletArgs::load(wallet_options, env.chain.as_ref(), &env.log, warnings) {
            Ok(Ok(args)) => args,
            Ok(Err(text)) => return Err(OpenError::Loading(refused(Status::Load, text))),
            Err(error) => return Err(OpenError::Loading(error.into())),
        };
        Self::load_existing(env, store, &file.client_name, warnings).map_err(OpenError::Loading)
    }

    /// The wallet, if what came after it was made or loaded did not fail. Else its file is closed.
    fn keep_if(self: Arc<Self>, made: Result<(), Failure>) -> Result<Arc<Self>, Failure> {
        let Err(failure) = made else {
            return Ok(self);
        };
        self.chain.stop_notifications();
        match Arc::try_unwrap(self) {
            Ok(wallet) => {
                let _ = wallet.into_locked().storage.close();
            }
            // Somebody is told something. What is left to do for the sidecar is done at the next open.
            Err(shared) => {
                let _ = shared.lock().storage.database().close();
            }
        }
        Err(failure)
    }

    pub(crate) fn lock_and<R>(&self, f: impl FnOnce(&Storage, &mut State) -> R) -> R {
        let mut guard = self.lock();
        let (st, state) = guard.split();
        f(st, state)
    }

    /// `CreateNew` (`core:src/wallet/wallet.cpp:3133-3186`), after `LoadWalletArgs`. Its errors are of a creation that failed.
    pub(crate) fn create_new(
        env: Environment,
        store: Store,
        flags: u64,
        born_encrypted: bool,
    ) -> Result<Arc<Self>, Failure> {
        let start = env.host.steady_millis();
        let wallet_file = store.database().file_name();
        let wallet = Arc::new(Self::new(env, store));
        let made: Result<(), Failure> = (|| {
            let mut guard = wallet.lock();
            let (st, state) = guard.split();
            if st.batch()?.write_version(CLIENT_VERSION).is_err() {
                return Err(creation_failed(format!(
                    "Error creating {wallet_file}: Could not write version metadata."
                )));
            }
            let mut batch = st.batch()?;
            st.init_flags(&mut batch, flags | WalletFlags::LAST_HARDENED_XPUB_CACHED)?;
            drop(batch);
            if !st.is_flag_set(WalletFlags::DESCRIPTORS) {
                return Err(WalletError::internal("Not a descriptor wallet").into());
            }
            if !born_encrypted {
                state.setup_wallet_generation(st)?;
            }
            if let Some(height) = st.chain.height()? {
                let hash = block_hash(st, height)?;
                state.set_last_block_processed(st, height, hash)?;
            }
            st.wallet_log(format!(
                "Wallet completed creation in {:>15}ms",
                st.host.steady_millis().saturating_sub(start)
            ));
            let _ = state.top_up_key_pool(st, 0)?;
            drop(guard);
            wallet.attach_chain(false)?.map_err(creation_failed)
        })();
        wallet.keep_if(made)
    }

    /// `LoadExisting` (`core:src/wallet/wallet.cpp:3188-3229`), after `LoadWalletArgs`. Its errors are of a load that failed.
    pub(crate) fn load_existing(
        env: Environment,
        store: Store,
        client_name: &str,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<Self>, Failure> {
        let start = env.host.steady_millis();
        let wallet = Arc::new(Self::new(env, store));
        let made: Result<(), Failure> = (|| {
            let mut guard = wallet.lock();
            let (st, state) = guard.split();
            let wallet_file = st.database().file_name();
            let result = state.populate_from_db(st).map_err(|error| match error {
                WalletError::PrivateKeysRefused => load_failed(MAIN_KEYS_REFUSED),
                error => error.into(),
            })?;
            match result.message(&wallet_file, client_name) {
                Some(LoadMessage::Warning(text)) => warnings.push(text),
                Some(LoadMessage::Error(text)) => return Err(load_failed(text)),
                None => {}
            }
            // Also in a wallet with a fault that it can be used with: its passphrase can be changed, too.
            st.finish_deletion();
            let rescan_required = result == DbErrors::NeedRescan;
            if st.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS)
                && state
                    .active_script_pub_key_mans()
                    .iter()
                    .any(|manager| manager.have_private_keys())
            {
                warnings.push(format!(
                    "Warning: Private keys detected in wallet {{{wallet_file}}} with disabled private keys"
                ));
            }
            st.wallet_log(format!(
                "Wallet completed loading in {:>15}ms",
                st.host.steady_millis().saturating_sub(start)
            ));
            let _ = state.top_up_key_pool(st, 0)?;
            drop(guard);
            wallet.attach_chain(rescan_required)?.map_err(load_failed)?;
            wallet.lock_and(|st, state| state.log_stats(st));
            Ok(())
        })();
        wallet.keep_if(made)
    }

    /// `AttachChain` (`core:src/wallet/wallet.cpp:3232-3350`). The inner error is Core's text.
    fn attach_chain(
        self: &Arc<Self>,
        rescan_required: bool,
    ) -> Result<Result<(), String>, WalletError> {
        let mut guard = self.lock();
        let (st, state) = guard.split();
        let chain: &dyn Chain = st.chain.as_ref();

        if !st.args.cross_chain
            && let Some(locator) = read_best_block(st)?
            && let Some(genesis) = locator.0.last()
            && chain.height()?.is_some()
            && block_hash(st, 0)? != *genesis
        {
            return Ok(Err("Wallet files should not be reused across chains. Restart bitcoind with -walletcrosschain to override.".to_owned()));
        }

        // Before the rescan, so that no block is missed. Calls wait until the wallet's lock is free.
        chain.handle_notifications(self)?;

        let mut rescan_height = 0;
        if !rescan_required
            && let Some(locator) = read_best_block(st)?
            && let Some(height) = chain.find_locator_fork(&locator)?
        {
            rescan_height = height;
        }

        let Some(tip_height) = chain.height()? else {
            state.set_last_block_processed_in_mem(-1, BlockHash::ZERO);
            return Ok(Ok(()));
        };
        let tip_hash = block_hash(st, tip_height)?;
        state.set_last_block_processed_in_mem(tip_height, tip_hash);
        if tip_height == rescan_height {
            return Ok(Ok(()));
        }

        // Blocks from before the wallet's birthday need not be read.
        rescan_height = chain
            .find_first_block_with_time_and_height(
                st.birth_time().saturating_sub(TIMESTAMP_WINDOW),
                rescan_height,
            )?
            .map_or(tip_height, |found| found.height);

        if chain.have_pruned()? || chain.has_assumed_valid_chain()? {
            let mut height = tip_height;
            while height > 0
                && chain.have_block_on_disk(height.saturating_sub(1))?
                && rescan_height != height
            {
                height = height.saturating_sub(1);
            }
            if rescan_height != height {
                return Ok(Err(if chain.have_pruned()? {
                    "Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of a pruned node)".to_owned()
                } else {
                    format!(
                        "Error loading wallet. Wallet requires blocks to be downloaded, and software does not currently support loading wallets while blocks are being downloaded out of order when using assumeutxo snapshots. Wallet should be able to load successfully after node sync reaches height {height}"
                    )
                }));
            }
        }

        chain.init_message("Rescanning…");
        st.wallet_log(format!(
            "Rescanning last {} blocks (from block {rescan_height})...",
            tip_height.saturating_sub(rescan_height)
        ));
        let mut reserver = RescanReserver::new(self.shared());
        if !reserver.reserve(false) {
            return Ok(Err(
                "Failed to acquire rescan reserver during wallet initialization".to_owned(),
            ));
        }
        let start_block = block_hash(st, rescan_height)?;
        let result = scan_for_wallet_transactions(
            &mut Access::Held(st, state),
            start_block,
            rescan_height,
            None,
            &reserver,
            true,
        )?;
        let (ScanStatus::Success, Some(height), Some(hash)) = (
            result.status,
            result.last_scanned_height,
            result.last_scanned_block,
        ) else {
            return Ok(Err(
                "Failed to rescan the wallet during initialization".to_owned()
            ));
        };
        state.set_last_block_processed(st, height, hash)?;
        Ok(Ok(()))
    }

    /// `postInitProcess` (`core:src/wallet/wallet.cpp:3362-3370`).
    fn post_init_process(&self) -> Result<(), WalletError> {
        self.resubmit_wallet_transactions(TxBroadcast::MempoolNoBroadcast, true)?;
        self.lock_and(|st, state| {
            let mut first_error = Ok(());
            st.chain.request_mempool_transactions(&mut |tx| {
                if first_error.is_ok() {
                    first_error = state.tx_added_to_mempool(st, tx);
                }
                state.touches(tx)
            })?;
            first_error
        })
    }

    /// `BackupWallet` (`core:src/wallet/wallet.cpp:3372-3376`).
    pub fn backup(&self, destination: &Path) -> Result<bool, WalletError> {
        let guard = self.lock();
        guard.write_best_block_for_copy()?;
        Ok(guard.storage.database().backup(destination))
    }

    /// [`Wallet::backup`] into the file the launcher opened for the call (`spec/06-security.md` SE-053). SQLite's copy is made
    /// in a directory of copies (`spec/05` WF-170) first, the wallet's or that of the wallet it is exported from: without
    /// one there is no backup.
    pub fn backup_into(
        &self,
        file: HandedFile,
        copies_dir: Option<&Path>,
    ) -> Result<bool, WalletError> {
        let guard = self.lock();
        guard.write_best_block_for_copy()?;
        Ok(copies_dir.is_some_and(|dir| {
            backup_scratch(dir)
                .is_ok_and(|scratch| guard.storage.database().backup_into(file, &scratch))
        }))
    }

    /// The first part of `RemoveWallet` (`core:src/wallet/wallet.cpp:173-196`): the chain tells the wallet nothing any more. The best block is not
    /// written when the node is away: the blocks since the one that was written last are read again at the next load.
    pub fn detach(&self) {
        let _ = self.lock_and(|st, state| state.write_best_block(st));
        self.chain.stop_notifications();
    }

    /// `FlushAndDeleteWallet` (`core:src/wallet/wallet.cpp:248-262`) of a wallet that nobody else has; else it comes back.
    pub fn release(self: Arc<Self>) -> Result<Result<(), DatabaseError>, Arc<Self>> {
        let wallet = Arc::try_unwrap(self)?;
        // Core's line has the name twice.
        wallet.wallet_log(format!(
            "Releasing wallet {}..",
            String::from_utf8_lossy(&wallet.name)
        ));
        Ok(wallet.into_locked().storage.close())
    }
}

impl Locked {
    /// The best block, for a copy of the file. When the node does not answer or the file takes no writes, the copy has the one
    /// that was written last, and while blocks of an import are unread, the one before them. The blocks since then are read when the copy is loaded, and
    /// the log says which one it is (`spec/04` CS-070).
    fn write_best_block_for_copy(&self) -> Result<(), WalletError> {
        let why = match self.state.write_best_block(&self.storage) {
            Err(WalletError::Chain(_)) => "The node does not answer",
            Err(WalletError::Database(_)) => "The wallet file takes no writes",
            Ok(()) if self.state.unread.is_some() => "Old blocks of an import are not read yet",
            other => return other,
        };
        let last = read_best_block(&self.storage)?
            .and_then(|locator| locator.0.first().copied())
            .map_or_else(|| "none".to_owned(), |hash| hash.to_string());
        self.storage.wallet_log(format!(
            "{why}: the last block that the backup knows is {last}"
        ));
        Ok(())
    }
}

fn block_hash(st: &Storage, height: i32) -> Result<BlockHash, WalletError> {
    st.chain
        .block_hash(height)?
        .ok_or(WalletError::Internal("The chain has no block at a height"))
}

/// `ReadBestBlock`. Core takes a record that cannot be read for none.
pub(super) fn read_best_block(st: &Storage) -> Result<Option<Locator>, WalletError> {
    Ok(st.batch()?.read_best_block().ok().flatten())
}

fn load_options(env: &Environment) -> LoadOptions {
    LoadOptions {
        wallet_name: String::from_utf8_lossy(&env.name).into_owned(),
        external_signer: true,
    }
}

impl Storage {
    /// The database, for another wallet.
    #[cfg(test)]
    pub(crate) fn into_store(self) -> Store {
        self.store
    }

    /// Closes the file.
    fn close(self) -> Result<(), DatabaseError> {
        match self.store {
            Store::File(open) => open.close(),
            Store::Memory(database) => database.close(),
        }
    }
}

impl State {
    /// `LogStats` (`core:src/wallet/wallet.h:956-962`).
    fn log_stats(&self, shared: &super::Shared) {
        shared.wallet_log(format!("setKeyPool.size() = {}", self.key_pool_size()));
        shared.wallet_log(format!("mapWallet.size() = {}", self.txs.len()));
        shared.wallet_log(format!(
            "m_address_book.size() = {}",
            self.address_book.len()
        ));
    }

    /// `PopulateWalletFromDB` (`core:src/wallet/wallet.cpp:2404-2456`) and `WalletBatch::LoadWallet` (`core:src/wallet/walletdb.cpp:1134-1226`),
    /// over `rbw_walletdb::load`. Core asserts that nothing is loaded yet.
    pub(crate) fn populate_from_db(&mut self, st: &Storage) -> Result<DbErrors, WalletError> {
        if !self.managers.is_empty() || st.flags() != 0 {
            return Err(WalletError::internal("The wallet is loaded already"));
        }
        let log = named_log(st);
        let check = LoadCheck::new(st.params, st.args.keypool_size);
        let mut batch = st.batch()?;
        let mut loaded = match load_wallet(&batch, &load_options(st), &check, &log) {
            Ok(loaded) => loaded,
            Err(result) => return Ok(result),
        };
        // `spec/06` SE-082: on the main chain a wallet that holds private keys is not opened, whoever made it. The audit of
        // its copy has refused it already, unless its records are the ones that we left. So far the file was only read; what
        // follows may write to it.
        if rbw_spkm::private_keys_refused(st.params) && loaded.have_private_keys() {
            return Err(WalletError::PrivateKeysRefused);
        }
        for tx in loaded.txs.values_mut() {
            update_stored_state(tx, st.chain.as_ref())?;
        }
        if loaded.result == DbErrors::LoadOk {
            // Core does not look whether the version was written.
            let _ = write_version(&mut batch, &mut loaded);
            if loaded.any_unordered() && reorder_transactions(&mut batch, &mut loaded).is_err() {
                return Ok(DbErrors::LoadFail);
            }
        }
        self.take_loaded(st, &loaded, check)?;
        self.abandon_coinbases(st)?;
        if loaded.result == DbErrors::LoadOk {
            if self.upgrade_descriptor_cache(st).is_err() {
                return Ok(DbErrors::Corrupt);
            }
            if remove_extraneous_master_keys(&mut batch, &mut loaded, &log).is_err() {
                return Ok(DbErrors::Corrupt);
            }
            st.master_keys.replace(loaded.master_keys);
        }
        Ok(loaded.result)
    }

    /// Puts what the file has into the wallet, in Core's order.
    fn take_loaded(
        &mut self,
        st: &Storage,
        loaded: &LoadedWallet,
        check: LoadCheck,
    ) -> Result<(), WalletError> {
        st.load_flags(loaded.flags);
        for manager in check.into_managers().into_values() {
            st.top_up_callback(&manager.get_script_pub_keys(), manager.get_id());
            self.add_script_pub_key_man(st, manager);
        }
        if st.is_flag_set(WalletFlags::EXTERNAL_SIGNER) {
            self.mark_all_of_signer();
        }
        self.take_address_book(st.params, loaded);
        for ((record, internal), id) in &loaded.active {
            self.load_active_script_pub_key_man(st, *id, output_type(*record), *internal)?;
        }
        st.master_keys.replace(loaded.master_keys.clone());
        for tx in loaded.txs.values() {
            self.load_to_wallet(st, WalletTx::from(tx.clone()))?;
        }
        for coin in &loaded.locked {
            self.load_locked_coin(*coin, true);
        }
        self.order_pos_next = loaded.order_pos_next;
        Ok(())
    }

    /// `LoadAddressBookRecords` (`core:src/wallet/walletdb.cpp:927-986`), of records that were read. A text that is no address is
    /// `CNoDestination`.
    fn take_address_book(&mut self, params: &'static AddressParams, loaded: &LoadedWallet) {
        let decode = |address: &SecretBytes| {
            key_io::decode_destination(address.expose(), params)
                .unwrap_or_else(|_| Destination::None(Script::new()))
        };
        let book = &loaded.address_book;
        for (address, label) in &book.names {
            let entry = self.address_book.entry(decode(address)).or_default();
            entry.label = Some(label.expose().to_vec());
        }
        for (address, purpose) in &book.purposes {
            let entry = self.address_book.entry(decode(address)).or_default();
            entry.purpose = *purpose;
        }
        for (address, datum) in &book.dest_data {
            match datum {
                DestData::PreviouslySpent => {
                    let entry = self.address_book.entry(decode(address)).or_default();
                    entry.previously_spent = true;
                }
                DestData::ReceiveRequest { id, request } => {
                    let entry = self.address_book.entry(decode(address)).or_default();
                    entry
                        .receive_requests
                        .insert(id.expose().to_vec(), request.expose().to_vec());
                }
                DestData::Other { .. } => {}
            }
        }
    }

    /// The end of `LoadTxRecords` (`core:src/wallet/walletdb.cpp:1079-1085`).
    fn abandon_coinbases(&mut self, st: &Storage) -> Result<(), WalletError> {
        let coinbases: Vec<_> = self
            .txs
            .values()
            .filter(|tx| tx.is_coin_base() && tx.is_inactive())
            .map(|tx| tx.txid())
            .collect();
        for txid in &coinbases {
            self.abandon_transaction(st, txid)?;
        }
        Ok(())
    }
}
