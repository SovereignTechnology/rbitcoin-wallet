//! `DescriptorScriptPubKeyMan` (`core:src/wallet/scriptpubkeyman.h:270-408`, `core:src/wallet/scriptpubkeyman.cpp:832-1676`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rbw_descriptor::{FlatSigningProvider, OutputType};
use rbw_keys::{
    AddressParams, Destination, ExtKey, Key, KeyId, PubKey, Script, SecretBytes, SecretString,
};
use rbw_walletdb::load::LoadedDescriptor;
use rbw_walletdb::records::DescriptorId;
use rbw_walletdb::wallet_batch::WalletBatch;

use crate::redacted_debug;
use crate::spkm::{KeyMetadata, ScriptPubKeyMan, SpkmError, WalletDestination};
use crate::storage::WalletStorage;
use crate::wallet_descriptor::WalletDescriptor;

/// `KeyMap`: private keys by the hash of their public key.
pub type KeyMap = BTreeMap<KeyId, Key>;

/// `CryptedKeyMap`: encrypted private keys, with their public keys.
pub type CryptedKeyMap = BTreeMap<KeyId, (PubKey, SecretBytes)>;

/// What skeletons answer.
const NOT_BUILT: SpkmError = SpkmError::Internal("not built yet");

/// What the manager's lock protects.
#[allow(dead_code)]
struct State {
    scripts: BTreeMap<Script, i32>,
    pub_keys: BTreeMap<PubKey, i32>,
    max_cached_index: i32,
    keys: KeyMap,
    crypted_keys: CryptedKeyMap,
    decryption_thoroughly_checked: bool,
    keypool_size: i64,
    descriptor: WalletDescriptor,
    signing_providers: BTreeMap<i32, FlatSigningProvider>,
}

/// The manager of one descriptor's scripts: `DescriptorScriptPubKeyMan` (`core:src/wallet/scriptpubkeyman.h:270-408`).
///
/// Scripts are made ahead from the cache of extended public keys, which the wallet file holds; that is all a wallet needs to
/// see its payments. The private keys, encrypted or not, are the ones written in the descriptor.
///
/// # Writes
///
/// A function without a batch writes in a transaction of its own, whatever it writes (WF-176); Core's does so only in
/// `TopUp`. When it fails, nothing is written and the manager is as it was. A function that ends in `_with_db` writes to
/// the caller's batch, for a caller that writes more in the same transaction. If that is aborted, the manager knows more
/// than the file and has to be dropped, as in Core.
///
/// # Not here
///
/// Core 32.1 has no `AddKey`, `AddCryptedKey`, `SetCache` or `SetupDescriptorGeneration` any more. The keys and the cache of a file come with
/// [`DescriptorScriptPubKeyMan::load_from_storage`], and a new descriptor with
/// [`DescriptorScriptPubKeyMan::generate_new_single_sig`].
pub struct DescriptorScriptPubKeyMan {
    id: DescriptorId,
    state: Mutex<State>,
}

redacted_debug! {
    DescriptorScriptPubKeyMan => "DescriptorScriptPubKeyMan",
}

impl DescriptorScriptPubKeyMan {
    fn new(id: DescriptorId, descriptor: WalletDescriptor, keypool_size: i64) -> Self {
        Self {
            id,
            state: Mutex::new(State {
                scripts: BTreeMap::new(),
                pub_keys: BTreeMap::new(),
                max_cached_index: -1,
                keys: KeyMap::new(),
                crypted_keys: CryptedKeyMap::new(),
                decryption_thoroughly_checked: false,
                keypool_size,
                descriptor,
                signing_providers: BTreeMap::new(),
            }),
        }
    }

    /// The lock of the manager (`cs_desc_man`). No function holds it and calls another one that takes it.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `LoadFromStorage` (`core:src/wallet/scriptpubkeyman.cpp:849-866`, `:1496-1527`): the manager of a descriptor in a file. Every
    /// index of the range has to expand from the cache (WF-057), no script may be there twice, and the keys are all encrypted
    /// or all not. An error is the text of Core's exception.
    pub fn load_from_storage(
        _storage: &dyn WalletStorage,
        id: DescriptorId,
        descriptor: WalletDescriptor,
        keypool_size: i64,
        _keys: KeyMap,
        _crypted_keys: CryptedKeyMap,
    ) -> Result<Self, SpkmError> {
        let _ = Self::new(id, descriptor, keypool_size);
        Err(NOT_BUILT)
    }

    /// [`DescriptorScriptPubKeyMan::load_from_storage`] for what `rbw_walletdb::load` found. No wallet is told of the scripts.
    pub fn from_loaded(
        _id: DescriptorId,
        _loaded: &LoadedDescriptor,
        _keypool_size: i64,
        _params: &'static AddressParams,
    ) -> Result<Self, SpkmError> {
        Err(NOT_BUILT)
    }

    /// `CreateFromImport` (`core:src/wallet/scriptpubkeyman.cpp:832-839`): the manager of a new descriptor, with the private keys of
    /// `provider`. Keys, caches and the descriptor are written.
    pub fn create_from_import(
        _storage: &dyn WalletStorage,
        _descriptor: WalletDescriptor,
        _keypool_size: i64,
        _provider: &FlatSigningProvider,
    ) -> Result<Self, SpkmError> {
        Err(NOT_BUILT)
    }

    /// `CreateFromMigration` (`core:src/wallet/scriptpubkeyman.cpp:841-847`): [`DescriptorScriptPubKeyMan::create_from_import`] in the
    /// caller's batch.
    pub fn create_from_import_with_db(
        _storage: &dyn WalletStorage,
        _batch: &mut WalletBatch<'_>,
        _descriptor: WalletDescriptor,
        _keypool_size: i64,
        _provider: &FlatSigningProvider,
    ) -> Result<Self, SpkmError> {
        Err(NOT_BUILT)
    }

    /// `GenerateNewSingleSig` (`core:src/wallet/scriptpubkeyman.cpp:868-895`): the manager of a new descriptor of one of the four
    /// kinds, below `master_key`. The caller has begun a transaction. `creation_time` is the time now.
    ///
    /// The wallet has to have the flag `DESCRIPTORS`, where Core asserts, and not `DISABLE_PRIVATE_KEYS`.
    pub fn generate_new_single_sig(
        _storage: &dyn WalletStorage,
        _batch: &mut WalletBatch<'_>,
        _keypool_size: i64,
        _master_key: &ExtKey,
        _output_type: OutputType,
        _internal: bool,
        _creation_time: u64,
    ) -> Result<Self, SpkmError> {
        Err(NOT_BUILT)
    }

    /// `GetNewDestination` in the caller's batch, for a caller that writes the address book in the same transaction. After
    /// [`SpkmError::Failed`] what was written stays, as in Core.
    pub fn get_new_destination_with_db(
        &self,
        _storage: &dyn WalletStorage,
        _batch: &mut WalletBatch<'_>,
        _output_type: OutputType,
    ) -> Result<Destination, SpkmError> {
        Err(NOT_BUILT)
    }

    /// `GetReservedDestination` in the caller's batch.
    pub fn get_reserved_destination_with_db(
        &self,
        _storage: &dyn WalletStorage,
        _batch: &mut WalletBatch<'_>,
        _output_type: OutputType,
    ) -> Result<(Destination, i64), SpkmError> {
        Err(NOT_BUILT)
    }

    /// `ReturnDestination` in the caller's batch.
    pub fn return_destination_with_db(
        &self,
        _storage: &dyn WalletStorage,
        _batch: &mut WalletBatch<'_>,
        _index: i64,
    ) {
    }

    /// `TopUpWithDB` (`core:src/wallet/scriptpubkeyman.cpp:1109-1169`).
    pub fn top_up_with_db(
        &self,
        _storage: &dyn WalletStorage,
        _batch: &mut WalletBatch<'_>,
        _size: u32,
    ) -> Result<bool, SpkmError> {
        Err(NOT_BUILT)
    }

    /// `MarkUnusedAddresses` in the caller's batch.
    pub fn mark_unused_addresses_with_db(
        &self,
        _storage: &dyn WalletStorage,
        _batch: &mut WalletBatch<'_>,
        _script: &Script,
    ) -> Result<Vec<WalletDestination>, SpkmError> {
        Err(NOT_BUILT)
    }

    /// `HasPrivKey` (`core:src/wallet/scriptpubkeyman.cpp:1070-1074`): whether there is this key, encrypted or not.
    pub fn has_priv_key(&self, id: &KeyId) -> bool {
        let state = self.lock();
        state.keys.contains_key(id) || state.crypted_keys.contains_key(id)
    }

    /// `GetKey` (`core:src/wallet/scriptpubkeyman.cpp:1076-1098`). `None` when it is not there or the wallet is locked.
    pub fn get_key(&self, _storage: &dyn WalletStorage, _id: &KeyId) -> Option<Key> {
        None
    }

    /// `GetSigningProvider` for a script (`core:src/wallet/scriptpubkeyman.cpp:1271-1283`), with the private keys at its index if they
    /// are asked for and can be had. `None` for a script that is not the manager's.
    ///
    /// Core's is private. [`ScriptPubKeyMan::get_solving_provider`] is the public way without private keys.
    pub fn get_signing_provider(
        &self,
        _storage: &dyn WalletStorage,
        _script: &Script,
        _include_private: bool,
    ) -> Option<FlatSigningProvider> {
        None
    }

    /// `GetSigningProvider` for a public key (`core:src/wallet/scriptpubkeyman.cpp:1285-1302`): always with private keys, and `None`
    /// unless that of this public key is among them. Only for signing.
    pub fn get_signing_provider_for_pub_key(
        &self,
        _storage: &dyn WalletStorage,
        _pub_key: &PubKey,
    ) -> Option<FlatSigningProvider> {
        None
    }

    /// `HasWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1529-1533`).
    pub fn has_wallet_descriptor(&self, descriptor: &WalletDescriptor) -> bool {
        self.lock().descriptor.is_canonically_equivalent(descriptor)
    }

    /// `CanUpdateToWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1653-1676`). An error is Core's text.
    pub fn can_update_to_wallet_descriptor(
        &self,
        _descriptor: &WalletDescriptor,
    ) -> Result<(), String> {
        Err(NOT_BUILT.message().to_owned())
    }

    /// `UpdateWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1617-1634`): takes the range, the creation time and the cache
    /// from another descriptor with the same text, and the keys from `provider`.
    pub fn update_wallet_descriptor(
        &self,
        _storage: &dyn WalletStorage,
        _descriptor: &WalletDescriptor,
        _provider: &FlatSigningProvider,
    ) -> Result<(), SpkmError> {
        Err(NOT_BUILT)
    }

    /// [`DescriptorScriptPubKeyMan::update_wallet_descriptor`] in the caller's batch.
    pub fn update_wallet_descriptor_with_db(
        &self,
        _storage: &dyn WalletStorage,
        _batch: &mut WalletBatch<'_>,
        _descriptor: &WalletDescriptor,
        _provider: &FlatSigningProvider,
    ) -> Result<(), SpkmError> {
        Err(NOT_BUILT)
    }

    /// `WriteDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1535-1542`).
    pub fn write_descriptor(&self, _storage: &dyn WalletStorage) -> Result<(), SpkmError> {
        Err(NOT_BUILT)
    }

    /// [`DescriptorScriptPubKeyMan::write_descriptor`] in the caller's batch.
    pub fn write_descriptor_with_db(&self, _batch: &mut WalletBatch<'_>) -> Result<(), SpkmError> {
        Err(NOT_BUILT)
    }

    /// `GetWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1544-1547`): a copy.
    pub fn get_wallet_descriptor(&self) -> WalletDescriptor {
        self.lock().descriptor.clone()
    }

    /// `GetScriptPubKeys` from an index on (`core:src/wallet/scriptpubkeyman.cpp:1554-1564`).
    pub fn get_script_pub_keys_from(&self, _minimum_index: i32) -> BTreeSet<Script> {
        BTreeSet::new()
    }

    /// `GetEndRange` (`core:src/wallet/scriptpubkeyman.cpp:1566-1569`): the index after the last one with scripts.
    pub fn get_end_range(&self) -> i32 {
        self.lock().max_cached_index.saturating_add(1)
    }

    /// `GetDescriptorString` (`core:src/wallet/scriptpubkeyman.cpp:1571-1586`): the text with private keys where the manager has
    /// them, or the normalized text without. `None` where Core answers false: no private key, or an extended key that is
    /// not known after its last hardened step.
    pub fn get_descriptor_string(
        &self,
        _storage: &dyn WalletStorage,
        _private: bool,
    ) -> Option<SecretString> {
        None
    }

    /// `UpgradeDescriptorCache` (`core:src/wallet/scriptpubkeyman.cpp:1588-1615`): puts the extended keys after the last hardened step
    /// into a cache of an old wallet that has none. Nothing when the wallet is locked or its flag says that it was done.
    pub fn upgrade_descriptor_cache(&self, _storage: &dyn WalletStorage) -> Result<(), SpkmError> {
        Err(NOT_BUILT)
    }

    /// [`DescriptorScriptPubKeyMan::upgrade_descriptor_cache`] in the caller's batch, for one that writes the flag with it.
    pub fn upgrade_descriptor_cache_with_db(
        &self,
        _storage: &dyn WalletStorage,
        _batch: &mut WalletBatch<'_>,
    ) -> Result<(), SpkmError> {
        Err(NOT_BUILT)
    }
}

impl ScriptPubKeyMan for DescriptorScriptPubKeyMan {
    fn is_mine(&self, script: &Script) -> bool {
        self.lock().scripts.contains_key(script)
    }

    fn get_id(&self) -> DescriptorId {
        self.id
    }

    fn get_metadata(&self, _destination: &Destination) -> Option<KeyMetadata> {
        None
    }
}
