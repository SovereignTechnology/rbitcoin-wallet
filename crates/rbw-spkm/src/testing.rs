//! What the tests share: a wallet, as far as a key manager needs one.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rbw_descriptor::{FlatSigningProvider, OutputType, parse};
use rbw_keys::hash::sha256;
use rbw_keys::{AddressParams, ExtKey, Key, Script, params};
use rbw_walletdb::dir::DatabaseOptions;
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::load::{LoadOptions, load_wallet};
use rbw_walletdb::log::{Level, Log, LogLine};
use rbw_walletdb::network::MessageStart;
use rbw_walletdb::rails::{Audit, OpenWallet, Rails, make_database};
use rbw_walletdb::records::{DescriptorId, RecordType};
use rbw_walletdb::sqlite::{Database, Settings};
use rbw_walletdb::wallet_batch::WalletBatch;

use crate::crypter::KeyingMaterial;
use crate::{
    DescriptorScriptPubKeyMan, LoadCheck, ScriptPubKeyMan, SpkmError, WalletDescriptor,
    WalletStorage,
};

/// A directory of its own that is removed at the end. It is on `/tmp`: in a Kata guest the shared directories are virtiofs,
/// on which no wallet is opened.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let path = PathBuf::from(format!(
            "/tmp/rbw-spkm-{}-{}-{name}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(std::fs::canonicalize(path).expect("temp dir"))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

enum Db {
    Memory(Database),
    File(Box<OpenWallet>),
}

/// A wallet that has the flag of descriptors.
pub(crate) struct TestWallet {
    db: Db,
    params: &'static AddressParams,
    pub(crate) log: Log,
    lines: Arc<Mutex<Vec<LogLine>>>,
    pub(crate) flags: Cell<u64>,
    pub(crate) encrypted: Cell<bool>,
    pub(crate) master_key: RefCell<Option<KeyingMaterial>>,
    pub(crate) topped_up: RefCell<Vec<(BTreeSet<Script>, DescriptorId)>>,
    pub(crate) can_get_changes: RefCell<Vec<DescriptorId>>,
    pub(crate) first_key_times: RefCell<Vec<(DescriptorId, i64)>>,
}

fn settings(log: &Log) -> Settings {
    Settings {
        network: MessageStart::REGTEST,
        client_name: "Bitcoin Core".to_owned(),
        log: log.clone(),
    }
}

impl TestWallet {
    /// Without a file, on regtest.
    pub(crate) fn new() -> Self {
        Self::on(&params::REGTEST)
    }

    /// Without a file.
    pub(crate) fn on(params: &'static AddressParams) -> Self {
        Self::with(params, |log| {
            Db::Memory(Database::in_memory(settings(log)).expect("a database"))
        })
    }

    /// In a directory, with the rails. One that is there is audited.
    pub(crate) fn in_dir(dir: &Path) -> Self {
        Self::with(&params::REGTEST, |log| {
            let rails = Rails {
                wallet_name: "w".to_owned(),
                copies_dir: dir.join("rbw-wallet-copies"),
                state_dir: dir.join("rbw-wallet-state"),
                version: "test".to_owned(),
                allow_network_fs: true,
                force_journal: false,
            };
            let check = LoadCheck::new(&params::REGTEST, 10);
            let options = LoadOptions {
                wallet_name: "w".to_owned(),
                external_signer: false,
            };
            let audit = Audit {
                options: &options,
                check: &check,
                refuse_keys: None,
            };
            let wallet = make_database(
                &dir.join("wallet"),
                &DatabaseOptions::default(),
                &rails,
                settings(log),
                Some(audit),
            );
            Db::File(Box::new(wallet.expect("a wallet")))
        })
    }

    fn with(params: &'static AddressParams, db: impl FnOnce(&Log) -> Db) -> Self {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let log = Log::new(move |line| sink.lock().expect("lines").push(line));
        Self {
            db: db(&log),
            params,
            log,
            lines,
            flags: Cell::new(WalletFlags::DESCRIPTORS),
            encrypted: Cell::new(false),
            master_key: RefCell::new(None),
            topped_up: RefCell::default(),
            can_get_changes: RefCell::default(),
            first_key_times: RefCell::default(),
        }
    }

    /// Closes the file.
    pub(crate) fn close(self) {
        if let Db::File(wallet) = self.db {
            wallet.close().expect("closed");
        }
    }

    /// WF-178, after the encryption.
    pub(crate) fn close_and_reopen(&self) {
        if let Db::File(wallet) = &self.db {
            assert!(wallet.database().rewrite());
            wallet.close_and_reopen().expect("reopened");
        }
    }

    /// Makes the wallet encrypted and unlocked, with this master key.
    pub(crate) fn unlock(&self, master_key: &KeyingMaterial) {
        self.encrypted.set(true);
        *self.master_key.borrow_mut() = Some(master_key.clone());
    }

    pub(crate) fn lock(&self) {
        *self.master_key.borrow_mut() = None;
    }

    pub(crate) fn batch(&self) -> WalletBatch<'_> {
        WalletBatch::new(self.database()).expect("a batch")
    }

    /// Writes the flags, without which no wallet loads.
    pub(crate) fn write_flags(&self) {
        let flags = WalletFlags::new(self.flags.get()).expect("known flags");
        self.batch().write_wallet_flags(flags).expect("written");
    }

    /// Every record, sorted.
    pub(crate) fn records(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        self.batch()
            .raw()
            .for_each(|key, value| {
                out.push((key.to_vec(), value.to_vec()));
                Ok::<_, ()>(())
            })
            .expect("records");
        out.sort();
        out
    }

    /// The number of records of a type.
    pub(crate) fn count(&self, kind: RecordType) -> usize {
        let records = self.records();
        records
            .iter()
            .filter(|(key, _)| RecordType::of_key(key).is_some_and(|(of, _)| of == kind))
            .count()
    }

    /// The log lines since the last time.
    pub(crate) fn lines(&self) -> Vec<(Level, String)> {
        std::mem::take(&mut *self.lines.lock().expect("lines"))
            .into_iter()
            .map(|line| (line.level, line.text))
            .collect()
    }

    /// The managers that a load of the file makes.
    pub(crate) fn load(&self, keypool: i64) -> BTreeMap<DescriptorId, DescriptorScriptPubKeyMan> {
        let check = LoadCheck::new(self.params, keypool);
        let options = LoadOptions {
            wallet_name: "w".to_owned(),
            external_signer: false,
        };
        load_wallet(&self.batch(), &options, &check, &self.log).expect("loads");
        check.into_managers()
    }

    /// `CreateDescriptor` (`core:src/wallet/test/util.cpp:125-143`) without the label, the descriptor's record and the wallet.
    pub(crate) fn import(
        &self,
        text: &str,
        range: (i32, i32),
        keypool: i64,
    ) -> Result<DescriptorScriptPubKeyMan, SpkmError> {
        let (descriptor, keys) = self.parse(text, range);
        DescriptorScriptPubKeyMan::create_from_import(self, descriptor, keypool, &keys)
    }

    /// A descriptor with a creation time of 1, and its keys.
    pub(crate) fn parse(
        &self,
        text: &str,
        range: (i32, i32),
    ) -> (WalletDescriptor, FlatSigningProvider) {
        let mut keys = FlatSigningProvider::default();
        let mut parsed = parse(text, self.params, &mut keys, false)
            .map_err(|error| error.message().to_owned())
            .expect("a descriptor");
        let descriptor = Arc::new(parsed.pop().expect("a descriptor"));
        (
            WalletDescriptor::new(descriptor, 1, range.0, range.1, 0),
            keys,
        )
    }

    /// A new descriptor, in a transaction.
    pub(crate) fn generate(
        &self,
        master: &ExtKey,
        output_type: OutputType,
        internal: bool,
        keypool: i64,
    ) -> Result<DescriptorScriptPubKeyMan, SpkmError> {
        let mut batch = self.batch();
        batch.txn_begin().expect("a transaction");
        let manager = DescriptorScriptPubKeyMan::generate_new_single_sig(
            self,
            &mut batch,
            keypool,
            master,
            output_type,
            internal,
            1_700_000_000,
        )?;
        batch.txn_commit().expect("committed");
        Ok(manager)
    }

    /// Encrypts managers as `EncryptWallet` does, and leaves the wallet unlocked.
    pub(crate) fn encrypt<'a>(
        &self,
        managers: impl IntoIterator<Item = &'a DescriptorScriptPubKeyMan>,
        master_key: &KeyingMaterial,
    ) {
        let mut batch = self.batch();
        batch.txn_begin().expect("a transaction");
        for manager in managers {
            assert!(manager.encrypt(master_key, &mut batch));
        }
        batch.txn_commit().expect("committed");
        drop(batch);
        self.unlock(master_key);
    }
}

impl WalletStorage for TestWallet {
    fn log_name(&self) -> String {
        "w".to_owned()
    }

    fn log(&self) -> &Log {
        &self.log
    }

    fn database(&self) -> &Database {
        match &self.db {
            Db::Memory(database) => database,
            Db::File(wallet) => wallet.database(),
        }
    }

    fn is_wallet_flag_set(&self, flag: u64) -> bool {
        self.flags.get() & flag != 0
    }

    fn unset_blank_wallet_flag(&self, batch: &mut WalletBatch<'_>) -> Result<(), SpkmError> {
        self.flags.set(self.flags.get() & !WalletFlags::BLANK);
        let flags = WalletFlags::new(self.flags.get()).expect("known flags");
        batch.write_wallet_flags(flags).map_err(|_| {
            SpkmError::Exception("UnsetWalletFlagWithDB: writing wallet flags failed".to_owned())
        })
    }

    fn with_encryption_key(&self, callback: &mut dyn FnMut(&KeyingMaterial) -> bool) -> bool {
        match &*self.master_key.borrow() {
            Some(key) => callback(key),
            None => callback(&KeyingMaterial::new(Vec::new())),
        }
    }

    fn has_encryption_keys(&self) -> bool {
        self.encrypted.get()
    }

    fn is_locked(&self) -> bool {
        self.encrypted.get() && self.master_key.borrow().is_none()
    }

    fn top_up_callback(&self, scripts: &BTreeSet<Script>, manager: DescriptorId) {
        self.topped_up.borrow_mut().push((scripts.clone(), manager));
    }

    fn params(&self) -> &'static AddressParams {
        self.params
    }

    fn notify_can_get_addresses_changed(&self, manager: DescriptorId) {
        self.can_get_changes.borrow_mut().push(manager);
    }

    fn notify_first_key_time_changed(&self, manager: DescriptorId, birth_time: i64) {
        self.first_key_times
            .borrow_mut()
            .push((manager, birth_time));
    }
}

/// A private key nobody uses, the same in every run.
pub(crate) fn key(number: u8) -> Key {
    Key::from_slice(&sha256(&[b's', number]), true).expect("a key")
}

/// A master key nobody uses, the same in every run.
pub(crate) fn master(number: u8) -> ExtKey {
    ExtKey::from_seed(&[number; 32]).expect("a seed")
}

/// The key of an encrypted wallet.
pub(crate) fn wallet_key(number: u8) -> KeyingMaterial {
    KeyingMaterial::new(sha256(&[b'w', number]).to_vec())
}
