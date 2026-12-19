//! The wallet of a process, or none, and what the process is told at start (`docs/m1-plan.md` section 1).

use std::collections::VecDeque;
use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rbw_ipc::WalletOption;
use rbw_keys::AddressParams;
use rbw_walletdb::Handed;
use rbw_walletdb::log::Log;
use rbw_walletdb::rails::Backup;

use crate::chain::{Chain, Host};
use crate::error::WalletError;
use crate::wallet::{
    CreateOptions, Environment, Failure, FileOptions, Options, Wallet, WalletArgs,
};

/// What the launcher is told. It answers when `settings.json` is up to date, with whether it is as the call wants it.
pub trait Launcher: Send + Sync {
    /// The wallet is open. `load_on_startup` is what the call says about the next start.
    fn opened(&self, load_on_startup: Option<bool>) -> bool;

    /// Nothing of the wallet is open any more.
    fn closed(&self, load_on_startup: Option<bool>) -> bool;

    /// `initWarning`, while the wallet of the startup is opened.
    fn warning(&self, text: &str);
}

/// What a process is told at start.
#[derive(Clone)]
pub struct ProcessConfig {
    /// The wallet's name, the bytes of the call or the option.
    pub wallet: Vec<u8>,
    /// The addresses of the chain.
    pub params: &'static AddressParams,
    /// The options that are set.
    pub options: Vec<WalletOption>,
    /// `-deprecatedrpc`.
    pub deprecated_rpc: Vec<Vec<u8>>,
    /// The file.
    pub file: FileOptions,
}

/// One process: the wallet, or none.
pub struct Process {
    pub(crate) config: ProcessConfig,
    pub(crate) chain: Arc<dyn Chain>,
    pub(crate) host: Arc<dyn Host>,
    pub(crate) launcher: Arc<dyn Launcher>,
    log: Log,
    /// The last in the order of locks: nothing is locked and nobody is asked while it is.
    wallet: Mutex<Option<Arc<Wallet>>>,
    /// Somebody has the wallet no more.
    released: Condvar,
    broken: AtomicBool,
    /// The files the launcher handed for calls, by the number of their request, until their call takes them
    /// (`spec/06-security.md` SE-053). Nothing else is locked while it is.
    handed: Mutex<VecDeque<(u64, Handed)>>,
    /// A file was handed.
    arrived: Condvar,
}

/// How many handed files wait for their calls at most. The edge has one call with a file per wallet at a time, and the
/// launcher hands a file before the edge sends its call: the oldest that are still here are of calls that ended first.
const HANDED_AT_MOST: usize = 4;

/// How long a call waits for its file. It comes on the launcher's channel and the call on the edge's, so the call can come
/// first; the launcher has written the file before it answers the edge, and its writes are bounded so (SE-024).
const HANDED_WAIT: Duration = Duration::from_secs(10);

impl fmt::Debug for Process {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Process(<redacted>)")
    }
}

/// The wallet, for the time of a call: an unload waits for its end.
pub struct InUse<'a> {
    // Dropped in this order.
    wallet: Arc<Wallet>,
    _released: Released<'a>,
}

struct Released<'a>(&'a Process);

impl Drop for Released<'_> {
    fn drop(&mut self) {
        drop(self.0.slot());
        self.0.released.notify_all();
    }
}

impl fmt::Debug for InUse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InUse(<redacted>)")
    }
}

impl Deref for InUse<'_> {
    type Target = Arc<Wallet>;

    fn deref(&self) -> &Arc<Wallet> {
        &self.wallet
    }
}

/// How long an unload waits before it looks again whether the wallet is free.
const RELEASE_INTERVAL: Duration = Duration::from_millis(100);

impl Process {
    /// A process without a wallet yet.
    pub fn new(
        config: ProcessConfig,
        chain: Arc<dyn Chain>,
        host: Arc<dyn Host>,
        launcher: Arc<dyn Launcher>,
        log: Log,
    ) -> Self {
        Self {
            config,
            chain,
            host,
            launcher,
            log,
            wallet: Mutex::new(None),
            released: Condvar::new(),
            broken: AtomicBool::new(false),
            handed: Mutex::new(VecDeque::new()),
            arrived: Condvar::new(),
        }
    }

    fn handed(&self) -> MutexGuard<'_, VecDeque<(u64, Handed)>> {
        self.handed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The launcher handed the file of the call of request `id`, or said why there is none.
    pub fn hand(&self, id: u64, file: Handed) {
        let dropped = {
            let mut handed = self.handed();
            let dropped = if handed.len() >= HANDED_AT_MOST {
                handed.pop_front()
            } else {
                None
            };
            handed.push_back((id, file));
            dropped
        };
        self.arrived.notify_all();
        drop(dropped);
    }

    /// The file of the call of request `id`: it is waited for, and [`Handed::missing`] when it does not come.
    pub(crate) fn take_file(&self, id: u64) -> Handed {
        let deadline = Instant::now() + HANDED_WAIT;
        let mut handed = self.handed();
        loop {
            if let Some(at) = handed.iter().position(|(one, _)| *one == id)
                && let Some((_, file)) = handed.remove(at)
            {
                return file;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Handed::missing();
            };
            handed = self
                .arrived
                .wait_timeout(handed, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The call of request `id` has ended: a file of it that it did not take goes.
    pub(crate) fn drop_file(&self, id: u64) {
        let dropped: VecDeque<_> = {
            let mut handed = self.handed();
            let (gone, kept): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut *handed)
                .into_iter()
                .partition(|(one, _)| *one == id);
            *handed = kept;
            gone
        };
        drop(dropped);
    }

    fn slot(&self) -> MutexGuard<'_, Option<Arc<Wallet>>> {
        self.wallet.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is in memory is not what is in the file ([`WalletError::Fatal`]): the process has to end, and the file is read again.
    pub fn is_broken(&self) -> bool {
        self.broken.load(Ordering::Acquire)
    }

    pub(crate) fn set_broken(&self) {
        self.broken.store(true, Ordering::Release);
    }

    /// The wallet, if one is open.
    pub fn wallet(&self) -> Option<InUse<'_>> {
        let wallet = Arc::clone(self.slot().as_ref()?);
        Some(self.in_use(wallet))
    }

    fn in_use(&self, wallet: Arc<Wallet>) -> InUse<'_> {
        InUse {
            wallet,
            _released: Released(self),
        }
    }

    /// Whether `-deprecatedrpc` names it: `rpcEnableDeprecated`.
    pub(crate) fn deprecated(&self, name: &str) -> bool {
        self.config
            .deprecated_rpc
            .iter()
            .any(|one| one == name.as_bytes())
    }

    pub(crate) fn environment(&self) -> Environment {
        Environment {
            name: self.config.wallet.clone(),
            chain: Arc::clone(&self.chain),
            host: Arc::clone(&self.host),
            log: self.log.clone(),
            params: self.config.params,
            args: WalletArgs::default(),
            copies_dir: Some(self.config.file.copies_dir.clone()),
        }
    }

    /// `UpdateWalletSetting` (`core:src/wallet/wallet.cpp:134-145`): the warning.
    fn setting_warning(load_on_startup: Option<bool>, updated: bool) -> Option<String> {
        match load_on_startup {
            Some(true) if !updated => Some("Wallet load on startup setting could not be updated, so wallet may not be loaded next node startup.".to_owned()),
            Some(false) if !updated => Some("Wallet load on startup setting could not be updated, so wallet may still be loaded next node startup.".to_owned()),
            _ => None,
        }
    }

    fn keep(
        &self,
        wallet: Arc<Wallet>,
        load_on_startup: Option<bool>,
        warnings: &mut Vec<String>,
    ) -> InUse<'_> {
        *self.slot() = Some(Arc::clone(&wallet));
        let updated = self.launcher.opened(load_on_startup);
        warnings.extend(Self::setting_warning(load_on_startup, updated));
        self.in_use(wallet)
    }

    /// `CreateWallet`.
    pub(crate) fn create(
        &self,
        options: &CreateOptions,
        load_on_startup: Option<bool>,
        warnings: &mut Vec<String>,
    ) -> Result<InUse<'_>, Failure> {
        let wallet = Wallet::create(
            self.environment(),
            &Options(&self.config.options),
            &self.config.file,
            options,
            warnings,
        )?;
        Ok(self.keep(wallet, load_on_startup, warnings))
    }

    /// `LoadWallet`.
    pub(crate) fn load(
        &self,
        load_on_startup: Option<bool>,
        warnings: &mut Vec<String>,
    ) -> Result<InUse<'_>, Failure> {
        let wallet = Wallet::load(
            self.environment(),
            &Options(&self.config.options),
            &self.config.file,
            warnings,
        )?;
        Ok(self.keep(wallet, load_on_startup, warnings))
    }

    /// `RestoreWallet`.
    pub(crate) fn restore(
        &self,
        backup: Backup<'_>,
        load_on_startup: Option<bool>,
        warnings: &mut Vec<String>,
    ) -> Result<InUse<'_>, Failure> {
        if self.wallet().is_some() {
            // What is open has a file, so that Core says what it says of one.
            let _ = self
                .config
                .file
                .check_restore(&self.config.wallet, &backup)?;
            return Err(WalletError::internal("The process has a wallet").into());
        }
        let wallet = Wallet::restore(
            self.environment(),
            &Options(&self.config.options),
            &self.config.file,
            backup,
            warnings,
        )?;
        Ok(self.keep(wallet, load_on_startup, warnings))
    }

    /// Opens the wallet of the startup (`core:src/wallet/load.cpp:118-165`, `:167-172`). The error is `initError`'s.
    pub fn open(&self) -> Result<(), String> {
        let mut warnings = Vec::new();
        let loaded = Wallet::load_at_start(
            self.environment(),
            &Options(&self.config.options),
            &self.config.file,
            &mut warnings,
        );
        if !warnings.is_empty() {
            self.launcher.warning(&warnings.join("\n"));
        }
        match loaded.and_then(|wallet| wallet.start()) {
            Ok(wallet) => {
                drop(self.keep(wallet, None, &mut Vec::new()));
                Ok(())
            }
            Err(Failure::Refused { text, .. }) => Err(text),
            Err(Failure::Wallet(error)) => Err(error.to_string()),
        }
    }

    /// `RemoveWallet` and `WaitForDeleteWallet` (`core:src/wallet/wallet.cpp:173-196`, `:264-283`): `false` when there is no wallet. The warnings
    /// are the setting's. Nobody who calls it may have the wallet.
    pub(crate) fn unload(&self, load_on_startup: Option<bool>, warnings: &mut Vec<String>) -> bool {
        let Some(wallet) = self.slot().take() else {
            return false;
        };
        wallet.detach();
        self.release(wallet);
        let updated = self.launcher.closed(load_on_startup);
        warnings.extend(Self::setting_warning(load_on_startup, updated));
        true
    }

    /// Waits until the wallet is nobody's, and closes its file.
    fn release(&self, wallet: Arc<Wallet>) {
        let mut slot = self.slot();
        while Arc::strong_count(&wallet) > 1 {
            slot = self
                .released
                .wait_timeout(slot, RELEASE_INTERVAL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        drop(slot);
        if let Ok(Err(error)) = wallet.release() {
            self.log.warning(error.text);
        }
    }

    /// The process ends: no call runs any more and none will come. The wallet is closed (`UnloadWallets`,
    /// `core:src/wallet/load.cpp:176-186`).
    pub fn stop(&self) {
        let Some(wallet) = self.slot().take() else {
            return;
        };
        wallet.detach();
        self.release(wallet);
    }

    /// What Core's scheduler does: the relock after `walletpassphrase`, and `MaybeResendWalletTxs`. The process calls it at least
    /// every second.
    pub fn tick(&self) -> Result<(), WalletError> {
        let Some(wallet) = self.wallet() else {
            return Ok(());
        };
        wallet.relock_if_due();
        let result = wallet.maybe_resend();
        if matches!(result, Err(WalletError::Fatal(_))) {
            self.set_broken();
        }
        result
    }
}
