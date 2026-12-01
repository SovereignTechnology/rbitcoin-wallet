//! `DescriptorScriptPubKeyMan` (`core:src/wallet/scriptpubkeyman.h:270-408`, `core:src/wallet/scriptpubkeyman.cpp:832-1676`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rbw_descriptor::signing_provider::SigningProvider;
use rbw_descriptor::{
    Descriptor, DescriptorCache, FlatSigningProvider, MuSig2SecNonces, OutputType,
    key_for_destination,
};
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::signature_data::SignatureData;
use rbw_keys::{
    AddressParams, Destination, ExtKey, Key, KeyId, OutPoint, PubKey, Script, SecretBytes,
    SecretString, Transaction, TxOut, extract_destination, script_for_destination,
};
use rbw_psbt::{PartiallySignedTransaction, PsbtError};
use rbw_sign::InputError;
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::load::LoadedDescriptor;
use rbw_walletdb::records::DescriptorId;
use rbw_walletdb::sqlite::BatchError;
use rbw_walletdb::wallet_batch::WalletBatch;

use crate::crypter::{decrypt_key, encrypt_secret};
use crate::redacted_debug;
use crate::signing::{PsbtFillOptions, SigningError};
use crate::spkm::{KeyMetadata, ScriptPubKeyMan, SpkmError, WalletDestination};
use crate::storage::{WalletStorage, wallet_log};
use crate::wallet_descriptor::{
    WalletDescriptor, generate_wallet_descriptor, write_descriptor_cache_items,
};

/// `KeyMap`: private keys by the hash of their public key.
pub type KeyMap = BTreeMap<KeyId, Key>;

/// `CryptedKeyMap`: encrypted private keys, with their public keys.
pub type CryptedKeyMap = BTreeMap<KeyId, (PubKey, SecretBytes)>;

/// What the manager's lock protects. Its functions run with the lock held, where Core's lock is recursive.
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
    /// `m_musig2_secnonces`: in memory only.
    musig2_sec_nonces: MuSig2SecNonces,
    undo: Option<Undo>,
}

/// What a transaction of the manager's own changed in memory, to be taken back if it is not committed.
struct Undo {
    descriptor: WalletDescriptor,
    max_cached_index: i32,
    scripts: Vec<(Script, Option<i32>)>,
    pub_keys: Vec<PubKey>,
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

impl State {
    fn new(descriptor: WalletDescriptor, keypool_size: i64) -> Self {
        Self {
            scripts: BTreeMap::new(),
            pub_keys: BTreeMap::new(),
            max_cached_index: -1,
            keys: KeyMap::new(),
            crypted_keys: CryptedKeyMap::new(),
            decryption_thoroughly_checked: false,
            keypool_size,
            descriptor,
            signing_providers: BTreeMap::new(),
            musig2_sec_nonces: MuSig2SecNonces::new(),
            undo: None,
        }
    }

    /// `HavePrivateKeys`.
    fn have_private_keys(&self) -> bool {
        !self.keys.is_empty() || !self.crypted_keys.is_empty()
    }

    /// `CanGetAddresses`.
    fn can_get_addresses(&self) -> bool {
        let descriptor = self.descriptor.descriptor();
        descriptor.is_single_type()
            && descriptor.is_range()
            && (self.have_private_keys()
                || self.descriptor.next() < self.descriptor.end()
                || descriptor.can_self_expand())
    }

    /// Changes the range, and tells the wallet when that changes [`State::can_get_addresses`].
    fn change_range<T>(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        change: impl FnOnce(&mut WalletDescriptor) -> T,
    ) -> T {
        let before = self.can_get_addresses();
        let answer = change(&mut self.descriptor);
        if before != self.can_get_addresses() {
            storage.notify_can_get_addresses_changed(id);
        }
        answer
    }

    /// `IncIndex`.
    fn inc_index(&mut self, id: DescriptorId, storage: &dyn WalletStorage) {
        self.change_range(id, storage, WalletDescriptor::inc_next);
    }

    /// `DecIndex`.
    fn dec_index(&mut self, id: DescriptorId, storage: &dyn WalletStorage) {
        self.change_range(id, storage, WalletDescriptor::dec_next);
    }

    /// `SetRangeEnd`.
    fn set_range_end(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        end: i32,
    ) -> Result<(), SpkmError> {
        self.change_range(id, storage, |descriptor| descriptor.set_end(end))
    }

    /// `GetKeys` (`core:src/wallet/scriptpubkeyman.cpp:1051-1068`). A key that does not decrypt is not there; Core's map has an
    /// invalid one.
    fn private_keys(&self, storage: &dyn WalletStorage) -> KeyMap {
        if !storage.has_encryption_keys() || storage.is_locked() {
            return self.keys.clone();
        }
        let mut keys = KeyMap::new();
        storage.with_encryption_key(&mut |master_key| {
            for (id, (pub_key, secret)) in &self.crypted_keys {
                if let Some(key) = decrypt_key(master_key, secret.expose(), pub_key) {
                    keys.insert(*id, key);
                }
            }
            true
        });
        keys
    }

    /// A provider with the private keys.
    fn key_provider(&self, storage: &dyn WalletStorage) -> FlatSigningProvider {
        FlatSigningProvider {
            keys: self.private_keys(storage),
            ..FlatSigningProvider::default()
        }
    }

    /// `ExpandFromCache` at an index, with what is needed to solve the scripts.
    fn expand_from_cache(&self, index: i32) -> Option<(Vec<Script>, FlatSigningProvider)> {
        let mut out = FlatSigningProvider::default();
        let scripts = self.descriptor.descriptor().expand_from_cache(
            u32::try_from(index).ok()?,
            &self.descriptor.cache,
            &mut out,
        )?;
        Some((scripts, out))
    }

    /// `m_map_pubkeys[pubkey] = i`, unless the key is there: any index is right where it and its private key can be derived.
    fn add_pub_keys(&mut self, provider: &FlatSigningProvider, index: i32) {
        for pub_key in provider.pub_keys.values() {
            if !self.pub_keys.contains_key(pub_key) {
                self.pub_keys.insert(*pub_key, index);
                if let Some(undo) = &mut self.undo {
                    undo.pub_keys.push(*pub_key);
                }
            }
        }
    }

    /// `m_map_script_pub_keys[script] = i`.
    fn add_script(&mut self, script: Script, index: i32) {
        let before = self.scripts.insert(script.clone(), index);
        if let Some(undo) = &mut self.undo {
            undo.scripts.push((script, before));
        }
    }

    /// Begins to note what changes.
    fn note(&mut self) {
        self.undo = Some(Undo {
            descriptor: self.descriptor.clone(),
            max_cached_index: self.max_cached_index,
            scripts: Vec::new(),
            pub_keys: Vec::new(),
        });
    }

    /// Takes back what was noted.
    fn take_back(&mut self) {
        let Some(undo) = self.undo.take() else {
            return;
        };
        self.descriptor = undo.descriptor;
        self.max_cached_index = undo.max_cached_index;
        for pub_key in undo.pub_keys {
            self.pub_keys.remove(&pub_key);
        }
        for (script, before) in undo.scripts.into_iter().rev() {
            match before {
                Some(index) => self.scripts.insert(script, index),
                None => self.scripts.remove(&script),
            };
        }
    }

    /// `Load` (`core:src/wallet/scriptpubkeyman.cpp:1496-1527`). The answer is the scripts.
    fn load(&mut self) -> Result<BTreeSet<Script>, SpkmError> {
        let mut new_scripts = BTreeSet::new();
        for index in self.descriptor.start()..self.descriptor.end() {
            let Some((scripts, out)) = self.expand_from_cache(index) else {
                return Err(SpkmError::exception(
                    "Error: Unable to expand wallet descriptor from cache",
                ));
            };
            for script in scripts {
                if let Some(before) = self.scripts.get(&script) {
                    return Err(SpkmError::Exception(format!(
                        "Error: Already loaded script at index {index} as being at index {before}"
                    )));
                }
                new_scripts.insert(script.clone());
                self.add_script(script, index);
            }
            self.add_pub_keys(&out, index);
            self.max_cached_index = self.max_cached_index.saturating_add(1);
        }
        Ok(new_scripts)
    }

    /// `AddDescriptorKeyWithDB` (`core:src/wallet/scriptpubkeyman.cpp:1199-1229`). An error, where Core asserts, for a wallet
    /// without private keys; and on a chain where they are refused.
    fn add_key(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        key: &Key,
    ) -> Result<bool, SpkmError> {
        if storage.is_wallet_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS) {
            return Err(SpkmError::Internal(
                "a private key for a wallet without private keys",
            ));
        }
        if !storage.private_keys_allowed() {
            return Err(SpkmError::PrivateKeysRefused);
        }
        let pub_key = key.pub_key();
        let key_id = pub_key.id();
        if self.keys.contains_key(&key_id) || self.crypted_keys.contains_key(&key_id) {
            return Ok(true);
        }
        if !storage.has_encryption_keys() {
            self.keys.insert(key_id, key.clone());
            return Ok(batch.write_descriptor_key(id, key).is_ok());
        }
        if storage.is_locked() {
            return Ok(false);
        }
        let secret = SecretBytes::new(key.expose_secret().to_vec());
        let mut crypted = None;
        if !storage.with_encryption_key(&mut |master_key| {
            crypted = encrypt_secret(master_key, &secret, &pub_key.hash());
            crypted.is_some()
        }) {
            return Ok(false);
        }
        let Some(crypted) = crypted.map(SecretBytes::new) else {
            return Ok(false);
        };
        let written = batch
            .write_crypted_descriptor_key(id, pub_key, crypted.expose())
            .is_ok();
        self.crypted_keys.insert(key_id, (pub_key, crypted));
        Ok(written)
    }

    /// `TopUpWithDB` (`core:src/wallet/scriptpubkeyman.cpp:1109-1169`).
    fn top_up(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        size: u32,
    ) -> Result<bool, SpkmError> {
        let mut new_scripts = BTreeSet::new();
        // A size beyond an `int32_t` is negative in Core, and the sum wraps: the range stays as it is.
        let target = if size > 0 {
            i32::try_from(size).ok()
        } else {
            i32::try_from(self.keypool_size).ok()
        };
        let new_end = if self.descriptor.descriptor().is_range() {
            target
                .and_then(|target| self.descriptor.next().checked_add(target))
                .map_or(self.descriptor.end(), |end| end.max(self.descriptor.end()))
        } else {
            1
        };
        let provider = self.key_provider(storage);
        for index in self.max_cached_index.saturating_add(1)..new_end {
            let Ok(position) = u32::try_from(index) else {
                return Ok(false);
            };
            let mut new_cache = DescriptorCache::new();
            let (scripts, out) = match self.expand_from_cache(index) {
                Some(expanded) => expanded,
                None => {
                    let mut out = FlatSigningProvider::default();
                    let Some(scripts) = self.descriptor.descriptor().expand(
                        position,
                        &provider,
                        &mut out,
                        Some(&mut new_cache),
                    ) else {
                        return Ok(false);
                    };
                    (scripts, out)
                }
            };
            for script in scripts {
                new_scripts.insert(script.clone());
                self.add_script(script, index);
            }
            self.add_pub_keys(&out, index);
            let new_items = self
                .descriptor
                .cache
                .merge_and_diff(&new_cache)
                .map_err(|mismatch| SpkmError::exception(mismatch.message()))?;
            write_descriptor_cache_items(batch, id, &new_items)
                .map_err(|_| SpkmError::exception("TopUpWithDB: writing cache items failed"))?;
            self.max_cached_index = self.max_cached_index.saturating_add(1);
        }
        self.set_range_end(id, storage, new_end)?;
        // Core does not look whether this was written.
        let _ = self.write(id, batch);
        if self.descriptor.end().checked_sub(1) != Some(self.max_cached_index) {
            return Err(SpkmError::Internal(
                "the cache of a descriptor is not as long as its range",
            ));
        }
        storage.top_up_callback(&new_scripts, id);
        Ok(true)
    }

    /// `WriteDescriptor` of the batch.
    fn write(&self, id: DescriptorId, batch: &mut WalletBatch<'_>) -> Result<(), BatchError> {
        batch.write_descriptor(id, &self.descriptor.to_record())
    }

    /// `GetNewDestination` (`core:src/wallet/scriptpubkeyman.cpp:933-970`).
    fn new_destination(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        output_type: OutputType,
    ) -> Result<Destination, SpkmError> {
        const RAN_OUT: &str = "Error: Keypool ran out, please call keypoolrefill first";
        if !self.can_get_addresses() {
            return Err(SpkmError::failed("No addresses available"));
        }
        // That it is of a single type is part of what was asked above.
        let Some(own_type) = self.descriptor.descriptor().output_type() else {
            return Err(SpkmError::Internal(
                "a descriptor without an address type gives no addresses",
            ));
        };
        if output_type != own_type {
            return Err(SpkmError::exception(
                "GetNewDestination: Types are inconsistent. Stored type does not match type of newly generated address",
            ));
        }
        self.top_up(id, storage, batch, 0)?;
        if self.descriptor.end() <= self.max_cached_index && !self.top_up(id, storage, batch, 1)? {
            return Err(SpkmError::failed(RAN_OUT));
        }
        let Some((scripts, _)) = self.expand_from_cache(self.descriptor.next()) else {
            return Err(SpkmError::failed(RAN_OUT));
        };
        let destination = match scripts.first().map(extract_destination) {
            Some((true, destination)) => destination,
            _ => {
                return Err(SpkmError::failed(
                    "Error: Cannot extract destination from the generated scriptpubkey",
                ));
            }
        };
        self.inc_index(id, storage);
        // Core does not look whether this was written.
        let _ = self.write(id, batch);
        Ok(destination)
    }

    /// `GetReservedDestination` (`core:src/wallet/scriptpubkeyman.cpp:1033-1039`).
    fn reserved_destination(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        output_type: OutputType,
    ) -> Result<(Destination, i64), SpkmError> {
        let destination = self.new_destination(id, storage, batch, output_type)?;
        Ok((destination, i64::from(self.descriptor.next()) - 1))
    }

    /// `ReturnDestination` (`core:src/wallet/scriptpubkeyman.cpp:1041-1049`).
    fn return_destination(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        index: i64,
    ) {
        // Only when it was the most recent one.
        if i64::from(self.descriptor.next()) - 1 == index {
            self.dec_index(id, storage);
        }
        // Core does not look whether this was written.
        let _ = self.write(id, batch);
    }

    /// `MarkUnusedAddresses` (`core:src/wallet/scriptpubkeyman.cpp:1171-1197`).
    fn mark_unused_addresses(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        script: &Script,
    ) -> Result<Vec<WalletDestination>, SpkmError> {
        let mut result = Vec::new();
        let Some(&index) = self.scripts.get(script) else {
            return Ok(result);
        };
        if index >= self.descriptor.next() {
            wallet_log(
                storage,
                &format!(
                    "MarkUnusedAddresses: Detected a used keypool item at index {index}, mark all keypool items up to this item as used"
                ),
            );
            for next in self.descriptor.next()..=index {
                let Some((scripts, _)) = self.expand_from_cache(next) else {
                    return Err(SpkmError::exception(
                        "MarkUnusedAddresses: Unable to expand descriptor from cache",
                    ));
                };
                let destination = scripts
                    .first()
                    .map_or(Destination::None(Script::new()), |script| {
                        extract_destination(script).1
                    });
                result.push(WalletDestination {
                    destination,
                    internal: None,
                });
                self.inc_index(id, storage);
            }
        }
        if !self.top_up(id, storage, batch, 0)? {
            wallet_log(
                storage,
                "MarkUnusedAddresses: Topping up keypool failed (locked wallet)",
            );
        }
        Ok(result)
    }

    /// `UpdateWithSigningProvider` (`core:src/wallet/scriptpubkeyman.cpp:1636-1651`).
    fn update_with_signing_provider(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        provider: &FlatSigningProvider,
    ) -> Result<(), SpkmError> {
        for key in provider.keys.values() {
            if !self.add_key(id, storage, batch, key)? {
                return Err(SpkmError::exception(
                    "UpdateWithSigningProvider: writing descriptor private key failed",
                ));
            }
        }
        if !self.top_up(id, storage, batch, 0)? {
            return Err(SpkmError::exception("Could not top up scriptPubKeys"));
        }
        Ok(())
    }

    /// `CanUpdateToWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1653-1676`).
    fn can_update(&self, descriptor: &WalletDescriptor) -> Result<(), String> {
        if !self.descriptor.is_canonically_equivalent(descriptor) {
            return Err(String::from("can only update matching descriptor"));
        }
        if !descriptor.descriptor().is_range() {
            return Ok(());
        }
        let own = &self.descriptor;
        if descriptor.start() > own.start() || descriptor.end() < own.end() {
            return Err(format!(
                "new range must include current range = [{},{}]",
                own.start(),
                i64::from(own.end()) - 1
            ));
        }
        Ok(())
    }

    /// `UpdateWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1617-1634`). After an error everything is as it was; Core's
    /// manager is left without scripts.
    fn update(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        descriptor: &WalletDescriptor,
        provider: &FlatSigningProvider,
    ) -> Result<BeforeUpdate, SpkmError> {
        self.can_update(descriptor).map_err(SpkmError::Failed)?;
        let before = BeforeUpdate {
            scripts: std::mem::take(&mut self.scripts),
            pub_keys: std::mem::take(&mut self.pub_keys),
            max_cached_index: std::mem::replace(&mut self.max_cached_index, -1),
            keys: self.keys.clone(),
            crypted_keys: self.crypted_keys.clone(),
            descriptor: self.descriptor.clone(),
        };
        self.descriptor.update_from(descriptor);
        match self.update_with_signing_provider(id, storage, batch, provider) {
            Ok(()) => Ok(before),
            Err(error) => {
                self.restore(before);
                Err(error)
            }
        }
    }

    fn restore(&mut self, before: BeforeUpdate) {
        self.scripts = before.scripts;
        self.pub_keys = before.pub_keys;
        self.max_cached_index = before.max_cached_index;
        self.keys = before.keys;
        self.crypted_keys = before.crypted_keys;
        self.descriptor = before.descriptor;
    }

    /// `UpgradeDescriptorCache` (`core:src/wallet/scriptpubkeyman.cpp:1588-1615`).
    fn upgrade_cache(
        &mut self,
        id: DescriptorId,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
    ) -> Result<(), SpkmError> {
        if storage.is_locked()
            || storage.is_wallet_flag_set(WalletFlags::LAST_HARDENED_XPUB_CACHED)
            || !self.descriptor.cache.all_last_hardened().is_empty()
        {
            return Ok(());
        }
        let mut new_cache = DescriptorCache::new();
        if self
            .descriptor
            .descriptor()
            .expand(
                0,
                &self.key_provider(storage),
                &mut FlatSigningProvider::default(),
                Some(&mut new_cache),
            )
            .is_none()
        {
            return Err(SpkmError::exception("Unable to expand descriptor"));
        }
        let new_items = self
            .descriptor
            .cache
            .merge_and_diff(&new_cache)
            .map_err(|mismatch| SpkmError::exception(mismatch.message()))?;
        write_descriptor_cache_items(batch, id, &new_items)
            .map_err(|_| SpkmError::exception("UpgradeDescriptorCache: writing cache items failed"))
    }

    /// `GetSigningProvider` for an index (`core:src/wallet/scriptpubkeyman.cpp:1304-1334`), with private keys if there is a wallet to
    /// decrypt them. The MuSig2 secret nonces are in it then, also without a `musig()`: a participant's key can be here.
    fn signing_provider(
        &mut self,
        index: i32,
        private: Option<&dyn WalletStorage>,
    ) -> Option<FlatSigningProvider> {
        let mut out = match self.signing_providers.get(&index) {
            Some(known) => known.clone(),
            None => {
                let (_, out) = self.expand_from_cache(index)?;
                self.signing_providers.insert(index, out.clone());
                out
            }
        };
        if let Some(storage) = private
            && self.have_private_keys()
        {
            self.descriptor.descriptor().expand_private(
                u32::try_from(index).ok()?,
                &self.key_provider(storage),
                &mut out,
            );
            out.musig2_sec_nonces = Some(self.musig2_sec_nonces.clone());
        }
        Some(out)
    }
}

/// What an update changes.
struct BeforeUpdate {
    scripts: BTreeMap<Script, i32>,
    pub_keys: BTreeMap<PubKey, i32>,
    max_cached_index: i32,
    keys: KeyMap,
    crypted_keys: CryptedKeyMap,
    descriptor: WalletDescriptor,
}

impl DescriptorScriptPubKeyMan {
    /// The manager of a descriptor that is new to the wallet (`core:src/wallet/scriptpubkeyman.h:326-331`).
    fn new(descriptor: WalletDescriptor, keypool_size: i64) -> Self {
        Self {
            id: DescriptorId(descriptor.descriptor().compat_hash()),
            state: Mutex::new(State::new(descriptor, keypool_size)),
        }
    }

    /// The lock of the manager (`cs_desc_man`). No function holds it and calls another one that takes it.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` in a transaction of its own, and commits it when that succeeds or answers [`SpkmError::Failed`], as what was
    /// made ahead until then is kept. Otherwise, and when it is not committed, the manager is as it was.
    ///
    /// `None` when there can be no transaction. The text of a commit that fails is `TopUp`'s
    /// (`core:src/wallet/scriptpubkeyman.cpp:1105`).
    fn in_transaction<T>(
        &self,
        storage: &dyn WalletStorage,
        f: impl FnOnce(&mut State, &mut WalletBatch<'_>) -> Result<T, SpkmError>,
    ) -> Result<Option<T>, SpkmError> {
        let mut state = self.lock();
        let mut batch = WalletBatch::new(storage.database())?;
        if batch.txn_begin().is_err() {
            return Ok(None);
        }
        state.note();
        let answer = f(&mut state, &mut batch);
        if matches!(answer, Ok(_) | Err(SpkmError::Failed(_))) {
            if batch.txn_commit().is_err() {
                state.take_back();
                return Err(commit_failed(storage));
            }
            state.undo = None;
        } else {
            // When this fails the transaction is still open, and the end of the batch deals with it.
            let _ = batch.txn_abort();
            state.take_back();
        }
        answer.map(Some)
    }

    /// `LoadFromStorage` (`core:src/wallet/scriptpubkeyman.cpp:849-866`, `:1496-1527`): the manager of a descriptor in a file. Every
    /// index of the range has to expand from the cache (WF-057), no script may be there twice, and the keys are all encrypted
    /// or all not. An error is the text of Core's exception.
    pub fn load_from_storage(
        storage: &dyn WalletStorage,
        id: DescriptorId,
        descriptor: WalletDescriptor,
        keypool_size: i64,
        keys: KeyMap,
        crypted_keys: CryptedKeyMap,
    ) -> Result<Self, SpkmError> {
        let (own, scripts) = Self::load(id, descriptor, keypool_size, keys, crypted_keys)?;
        storage.top_up_callback(&scripts, id);
        Ok(own)
    }

    /// [`DescriptorScriptPubKeyMan::load_from_storage`] for what `rbw_walletdb::load` found. No wallet is told of the scripts.
    pub fn from_loaded(
        id: DescriptorId,
        loaded: &LoadedDescriptor,
        keypool_size: i64,
        params: &'static AddressParams,
    ) -> Result<Self, SpkmError> {
        let descriptor = WalletDescriptor::from_loaded(loaded, params)
            .map_err(|_| SpkmError::Internal("a descriptor that was parsed before"))?;
        let keys = loaded
            .keys
            .iter()
            .map(|(pub_key, key)| (pub_key.id(), key.clone()))
            .collect();
        let crypted_keys = loaded
            .crypted_keys
            .iter()
            .map(|(pub_key, secret)| (pub_key.id(), (*pub_key, secret.clone())))
            .collect();
        Self::load(id, descriptor, keypool_size, keys, crypted_keys).map(|(own, _)| own)
    }

    fn load(
        id: DescriptorId,
        descriptor: WalletDescriptor,
        keypool_size: i64,
        keys: KeyMap,
        crypted_keys: CryptedKeyMap,
    ) -> Result<(Self, BTreeSet<Script>), SpkmError> {
        if !keys.is_empty() && !crypted_keys.is_empty() {
            return Err(SpkmError::exception(
                "Wallet contains both unencrypted and encrypted keys",
            ));
        }
        let mut state = State::new(descriptor, keypool_size);
        state.keys = keys;
        state.crypted_keys = crypted_keys;
        let scripts = state.load()?;
        let own = Self {
            id,
            state: Mutex::new(state),
        };
        Ok((own, scripts))
    }

    /// `CreateFromImport` (`core:src/wallet/scriptpubkeyman.cpp:832-839`): the manager of a new descriptor, with the private keys of
    /// `provider`. Keys, caches and the descriptor are written.
    pub fn create_from_import(
        storage: &dyn WalletStorage,
        descriptor: WalletDescriptor,
        keypool_size: i64,
        provider: &FlatSigningProvider,
    ) -> Result<Self, SpkmError> {
        let own = Self::new(descriptor, keypool_size);
        own.in_transaction(storage, |state, batch| {
            state.update_with_signing_provider(own.id, storage, batch, provider)
        })?
        .ok_or(NO_TRANSACTION)?;
        Ok(own)
    }

    /// `CreateFromMigration` (`core:src/wallet/scriptpubkeyman.cpp:841-847`): [`DescriptorScriptPubKeyMan::create_from_import`] in the
    /// caller's batch.
    pub fn create_from_import_with_db(
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        descriptor: WalletDescriptor,
        keypool_size: i64,
        provider: &FlatSigningProvider,
    ) -> Result<Self, SpkmError> {
        let own = Self::new(descriptor, keypool_size);
        own.lock()
            .update_with_signing_provider(own.id, storage, batch, provider)?;
        Ok(own)
    }

    /// `GenerateNewSingleSig` (`core:src/wallet/scriptpubkeyman.cpp:868-895`): the manager of a new descriptor of one of the four
    /// kinds, below `master_key`. The caller has begun a transaction. `creation_time` is the time now.
    ///
    /// The wallet has to have the flag `DESCRIPTORS`, where Core asserts, and not `DISABLE_PRIVATE_KEYS`.
    pub fn generate_new_single_sig(
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        keypool_size: i64,
        master_key: &ExtKey,
        output_type: OutputType,
        internal: bool,
        creation_time: u64,
    ) -> Result<Self, SpkmError> {
        let descriptor = generate_wallet_descriptor(
            &master_key.neuter(),
            output_type,
            internal,
            creation_time,
            storage.params(),
        )
        .ok_or(SpkmError::Internal("no descriptor of this address type"))?;
        let own = Self::new(descriptor, keypool_size);
        {
            let mut state = own.lock();
            if !storage.is_wallet_flag_set(WalletFlags::DESCRIPTORS) {
                return Err(SpkmError::Internal(
                    "a descriptor for a wallet without descriptors",
                ));
            }
            if !state.add_key(own.id, storage, batch, &master_key.key)? {
                return Err(SpkmError::exception(
                    "GenerateNewSingleSig: writing descriptor master private key failed",
                ));
            }
            if state.write(own.id, batch).is_err() {
                return Err(SpkmError::exception(
                    "GenerateNewSingleSig: writing descriptor failed",
                ));
            }
            if storage.has_encryption_keys() {
                state.decryption_thoroughly_checked = true;
            }
            // Core does not look whether there was enough to make scripts.
            state.top_up(own.id, storage, batch, 0)?;
            storage.unset_blank_wallet_flag(batch)?;
        }
        Ok(own)
    }

    /// `ExternalSignerScriptPubKeyMan::CreateNew` (`core:src/wallet/external_signer_scriptpubkeyman.cpp:29-52`): the manager of a descriptor
    /// that an external signer gave. The caller has begun a transaction. `creation_time` is the time now.
    ///
    /// The wallet has to have the flags `DESCRIPTORS` and `EXTERNAL_SIGNER`, where Core asserts.
    pub fn create_for_external_signer(
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        keypool_size: i64,
        descriptor: Arc<Descriptor>,
        creation_time: u64,
    ) -> Result<Self, SpkmError> {
        let descriptor = WalletDescriptor::new(descriptor, creation_time, 0, 0, 0);
        let own = Self::new(descriptor, keypool_size);
        {
            let mut state = own.lock();
            if !storage.is_wallet_flag_set(WalletFlags::DESCRIPTORS)
                || !storage.is_wallet_flag_set(WalletFlags::EXTERNAL_SIGNER)
            {
                return Err(SpkmError::Internal(
                    "a descriptor of a signer for a wallet that has none",
                ));
            }
            if state.write(own.id, batch).is_err() {
                return Err(SpkmError::exception("CreateNew: writing descriptor failed"));
            }
            // Core does not look whether there was enough to make scripts.
            state.top_up(own.id, storage, batch, 0)?;
            storage.unset_blank_wallet_flag(batch)?;
        }
        Ok(own)
    }

    /// `GetNewDestination` in the caller's batch, for a caller that writes the address book in the same transaction. After
    /// [`SpkmError::Failed`] what was written stays, as in Core.
    pub fn get_new_destination_with_db(
        &self,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        output_type: OutputType,
    ) -> Result<Destination, SpkmError> {
        self.lock()
            .new_destination(self.id, storage, batch, output_type)
    }

    /// `GetReservedDestination` in the caller's batch.
    pub fn get_reserved_destination_with_db(
        &self,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        output_type: OutputType,
    ) -> Result<(Destination, i64), SpkmError> {
        self.lock()
            .reserved_destination(self.id, storage, batch, output_type)
    }

    /// `ReturnDestination` in the caller's batch.
    pub fn return_destination_with_db(
        &self,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        index: i64,
    ) {
        self.lock()
            .return_destination(self.id, storage, batch, index);
    }

    /// `TopUpWithDB` (`core:src/wallet/scriptpubkeyman.cpp:1109-1169`).
    pub fn top_up_with_db(
        &self,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        size: u32,
    ) -> Result<bool, SpkmError> {
        self.lock().top_up(self.id, storage, batch, size)
    }

    /// `MarkUnusedAddresses` in the caller's batch.
    pub fn mark_unused_addresses_with_db(
        &self,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        script: &Script,
    ) -> Result<Vec<WalletDestination>, SpkmError> {
        self.lock()
            .mark_unused_addresses(self.id, storage, batch, script)
    }

    /// `HasPrivKey` (`core:src/wallet/scriptpubkeyman.cpp:1070-1074`): whether there is this key, encrypted or not.
    pub fn has_priv_key(&self, id: &KeyId) -> bool {
        let state = self.lock();
        state.keys.contains_key(id) || state.crypted_keys.contains_key(id)
    }

    /// `GetKey` (`core:src/wallet/scriptpubkeyman.cpp:1076-1098`). `None` when it is not there or the wallet is locked.
    pub fn get_key(&self, storage: &dyn WalletStorage, id: &KeyId) -> Option<Key> {
        let state = self.lock();
        if !storage.has_encryption_keys() || storage.is_locked() {
            return state.keys.get(id).cloned();
        }
        let (pub_key, secret) = state.crypted_keys.get(id)?;
        let mut key = None;
        storage.with_encryption_key(&mut |master_key| {
            key = decrypt_key(master_key, secret.expose(), pub_key);
            key.is_some()
        });
        key
    }

    /// `GetSigningProvider` for a script (`core:src/wallet/scriptpubkeyman.cpp:1271-1283`), with the private keys at its index if they
    /// are asked for and can be had. `None` for a script that is not the manager's.
    ///
    /// Core's is private. [`ScriptPubKeyMan::get_solving_provider`] is the public way without private keys.
    pub fn get_signing_provider(
        &self,
        storage: &dyn WalletStorage,
        script: &Script,
        include_private: bool,
    ) -> Option<FlatSigningProvider> {
        self.provider_for_script(script, include_private.then_some(storage))
    }

    /// `GetSigningProvider` for a script, with private keys if there is a wallet to decrypt them.
    pub(crate) fn provider_for_script(
        &self,
        script: &Script,
        private: Option<&dyn WalletStorage>,
    ) -> Option<FlatSigningProvider> {
        let mut state = self.lock();
        let index = *state.scripts.get(script)?;
        state.signing_provider(index, private)
    }

    /// `GetSigningProvider` for a public key (`core:src/wallet/scriptpubkeyman.cpp:1285-1302`): always with private keys, and `None`
    /// unless that of this public key is among them. Only for signing.
    pub fn get_signing_provider_for_pub_key(
        &self,
        storage: &dyn WalletStorage,
        pub_key: &PubKey,
    ) -> Option<FlatSigningProvider> {
        let mut state = self.lock();
        let index = *state.pub_keys.get(pub_key)?;
        // Core does not expect that there is none.
        let out = state.signing_provider(index, Some(storage))?;
        out.have_key(&pub_key.id()).then_some(out)
    }

    /// `HasWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1529-1533`).
    pub fn has_wallet_descriptor(&self, descriptor: &WalletDescriptor) -> bool {
        self.lock().descriptor.is_canonically_equivalent(descriptor)
    }

    /// `CanUpdateToWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1653-1676`). An error is Core's text.
    pub fn can_update_to_wallet_descriptor(
        &self,
        descriptor: &WalletDescriptor,
    ) -> Result<(), String> {
        self.lock().can_update(descriptor)
    }

    /// `UpdateWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1617-1634`): takes the range, the creation time and the cache
    /// from another descriptor with the same text, and the keys from `provider`.
    pub fn update_wallet_descriptor(
        &self,
        storage: &dyn WalletStorage,
        descriptor: &WalletDescriptor,
        provider: &FlatSigningProvider,
    ) -> Result<(), SpkmError> {
        let mut state = self.lock();
        state.can_update(descriptor).map_err(SpkmError::Failed)?;
        let mut batch = WalletBatch::new(storage.database())?;
        batch.txn_begin().map_err(|_| NO_TRANSACTION)?;
        match state.update(self.id, storage, &mut batch, descriptor, provider) {
            Ok(before) => {
                if batch.txn_commit().is_err() {
                    state.restore(before);
                    return Err(commit_failed(storage));
                }
            }
            Err(error) => {
                // When this fails the transaction is still open, and the end of the batch deals with it.
                let _ = batch.txn_abort();
                return Err(error);
            }
        }
        self.notify_first_key_time(storage, &state);
        Ok(())
    }

    /// [`DescriptorScriptPubKeyMan::update_wallet_descriptor`] in the caller's batch.
    pub fn update_wallet_descriptor_with_db(
        &self,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
        descriptor: &WalletDescriptor,
        provider: &FlatSigningProvider,
    ) -> Result<(), SpkmError> {
        let mut state = self.lock();
        state.update(self.id, storage, batch, descriptor, provider)?;
        self.notify_first_key_time(storage, &state);
        Ok(())
    }

    fn notify_first_key_time(&self, storage: &dyn WalletStorage, state: &State) {
        storage.notify_first_key_time_changed(self.id, time(state.descriptor.creation_time));
    }

    /// `WriteDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1535-1542`).
    pub fn write_descriptor(&self, storage: &dyn WalletStorage) -> Result<(), SpkmError> {
        let state = self.lock();
        let mut batch = WalletBatch::new(storage.database())?;
        state.write(self.id, &mut batch).map_err(write_failed)
    }

    /// [`DescriptorScriptPubKeyMan::write_descriptor`] in the caller's batch.
    pub fn write_descriptor_with_db(&self, batch: &mut WalletBatch<'_>) -> Result<(), SpkmError> {
        self.lock().write(self.id, batch).map_err(write_failed)
    }

    /// `GetWalletDescriptor` (`core:src/wallet/scriptpubkeyman.cpp:1544-1547`): a copy.
    pub fn get_wallet_descriptor(&self) -> WalletDescriptor {
        self.lock().descriptor.clone()
    }

    /// `GetScriptPubKeys` from an index on (`core:src/wallet/scriptpubkeyman.cpp:1554-1564`).
    pub fn get_script_pub_keys_from(&self, minimum_index: i32) -> BTreeSet<Script> {
        self.lock()
            .scripts
            .iter()
            .filter(|&(_, &index)| index >= minimum_index)
            .map(|(script, _)| script.clone())
            .collect()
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
        storage: &dyn WalletStorage,
        private: bool,
    ) -> Option<SecretString> {
        let state = self.lock();
        let provider = state.key_provider(storage);
        let descriptor = state.descriptor.descriptor();
        if private {
            let printed = descriptor.to_private_string(&provider);
            return printed.text.filter(|_| printed.has_private_key);
        }
        descriptor.to_normalized_string(&provider, Some(&state.descriptor.cache))
    }

    /// `UpgradeDescriptorCache` (`core:src/wallet/scriptpubkeyman.cpp:1588-1615`): puts the extended keys after the last hardened step
    /// into a cache of an old wallet that has none. Nothing when the wallet is locked or its flag says that it was done.
    pub fn upgrade_descriptor_cache(&self, storage: &dyn WalletStorage) -> Result<(), SpkmError> {
        self.in_transaction(storage, |state, batch| {
            state.upgrade_cache(self.id, storage, batch)
        })?
        .ok_or(NO_TRANSACTION)
    }

    /// [`DescriptorScriptPubKeyMan::upgrade_descriptor_cache`] in the caller's batch, for one that writes the flag with it.
    pub fn upgrade_descriptor_cache_with_db(
        &self,
        storage: &dyn WalletStorage,
        batch: &mut WalletBatch<'_>,
    ) -> Result<(), SpkmError> {
        self.lock().upgrade_cache(self.id, storage, batch)
    }
}

/// Where Core would go on without a transaction, or wait for one.
const NO_TRANSACTION: SpkmError =
    SpkmError::Internal("the wallet file takes no transaction at this moment");

fn commit_failed(storage: &dyn WalletStorage) -> SpkmError {
    SpkmError::Exception(format!(
        "Error during descriptors keypool top up. Cannot commit changes for wallet [{}]",
        storage.log_name()
    ))
}

fn write_failed(_: BatchError) -> SpkmError {
    SpkmError::exception("WriteDescriptor: writing descriptor failed")
}

/// Core's conversion of a creation time.
fn time(creation_time: u64) -> i64 {
    creation_time.cast_signed()
}

impl ScriptPubKeyMan for DescriptorScriptPubKeyMan {
    fn get_new_destination(
        &self,
        storage: &dyn WalletStorage,
        output_type: OutputType,
    ) -> Result<Destination, SpkmError> {
        self.in_transaction(storage, |state, batch| {
            state.new_destination(self.id, storage, batch, output_type)
        })?
        .ok_or(NO_TRANSACTION)
    }

    fn is_mine(&self, script: &Script) -> bool {
        self.lock().scripts.contains_key(script)
    }

    /// `CheckDecryptionKey` (`core:src/wallet/scriptpubkeyman.cpp:978-1008`).
    fn check_decryption_key(
        &self,
        storage: &dyn WalletStorage,
        master_key: &SecretBytes,
    ) -> Result<bool, SpkmError> {
        let mut state = self.lock();
        if !state.keys.is_empty() {
            return Ok(false);
        }
        let mut pass = state.crypted_keys.is_empty();
        let mut fail = false;
        for (pub_key, secret) in state.crypted_keys.values() {
            if decrypt_key(master_key, secret.expose(), pub_key).is_none() {
                fail = true;
                break;
            }
            pass = true;
            if state.decryption_thoroughly_checked {
                break;
            }
        }
        if pass && fail {
            storage
                .log()
                .warning("The wallet is probably corrupted: Some keys decrypt but not all.");
            return Err(SpkmError::exception(
                "Error unlocking wallet: some keys decrypt but not all. Your wallet file may be corrupt.",
            ));
        }
        if fail || !pass {
            return Ok(false);
        }
        state.decryption_thoroughly_checked = true;
        Ok(true)
    }

    /// `Encrypt` (`core:src/wallet/scriptpubkeyman.cpp:1010-1031`). Core does not look whether a key was written; here one that was
    /// not is a failure, and the manager keeps its keys as they are. After a success the plain keys are only in the file, until
    /// the batch is committed: when that fails the manager is not to be used any more. Core stops the process then.
    fn encrypt(&self, master_key: &SecretBytes, batch: &mut WalletBatch<'_>) -> bool {
        let mut state = self.lock();
        if !state.crypted_keys.is_empty() {
            return false;
        }
        let mut crypted_keys = CryptedKeyMap::new();
        for key in state.keys.values() {
            let pub_key = key.pub_key();
            let secret = SecretBytes::new(key.expose_secret().to_vec());
            let Some(crypted) = encrypt_secret(master_key, &secret, &pub_key.hash()) else {
                return false;
            };
            if batch
                .write_crypted_descriptor_key(self.id, pub_key, &crypted)
                .is_err()
            {
                return false;
            }
            crypted_keys.insert(pub_key.id(), (pub_key, SecretBytes::new(crypted)));
        }
        state.crypted_keys = crypted_keys;
        state.keys.clear();
        true
    }

    fn get_reserved_destination(
        &self,
        storage: &dyn WalletStorage,
        output_type: OutputType,
        _internal: bool,
    ) -> Result<(Destination, i64), SpkmError> {
        self.in_transaction(storage, |state, batch| {
            state.reserved_destination(self.id, storage, batch, output_type)
        })?
        .ok_or(NO_TRANSACTION)
    }

    fn return_destination(
        &self,
        storage: &dyn WalletStorage,
        index: i64,
        _internal: bool,
        _destination: &Destination,
    ) -> Result<(), SpkmError> {
        let mut state = self.lock();
        let mut batch = WalletBatch::new(storage.database())?;
        state.return_destination(self.id, storage, &mut batch, index);
        Ok(())
    }

    /// `TopUp` (`core:src/wallet/scriptpubkeyman.cpp:1100-1107`).
    fn top_up(&self, storage: &dyn WalletStorage, size: u32) -> Result<bool, SpkmError> {
        let topped_up = self.in_transaction(storage, |state, batch| {
            state.top_up(self.id, storage, batch, size)
        })?;
        Ok(topped_up.unwrap_or(false))
    }

    fn mark_unused_addresses(
        &self,
        storage: &dyn WalletStorage,
        script: &Script,
    ) -> Result<Vec<WalletDestination>, SpkmError> {
        // Most scripts of a block are not the manager's, and need no transaction.
        if !self.is_mine(script) {
            return Ok(Vec::new());
        }
        self.in_transaction(storage, |state, batch| {
            state.mark_unused_addresses(self.id, storage, batch, script)
        })?
        .ok_or(NO_TRANSACTION)
    }

    fn is_hd_enabled(&self) -> bool {
        self.lock().descriptor.descriptor().is_range()
    }

    fn can_get_addresses(&self, _internal: bool) -> bool {
        self.lock().can_get_addresses()
    }

    fn have_private_keys(&self) -> bool {
        self.lock().have_private_keys()
    }

    fn have_crypted_keys(&self) -> bool {
        !self.lock().crypted_keys.is_empty()
    }

    /// `GetKeyPoolSize` (`core:src/wallet/scriptpubkeyman.cpp:1259-1263`): a difference that Core makes unsigned.
    fn get_key_pool_size(&self) -> u32 {
        let state = self.lock();
        state
            .descriptor
            .end()
            .wrapping_sub(state.descriptor.next())
            .cast_unsigned()
    }

    fn get_time_first_key(&self) -> i64 {
        time(self.lock().descriptor.creation_time)
    }

    /// `GetMetadata` (`core:src/wallet/scriptpubkeyman.cpp:1473-1489`).
    fn get_metadata(&self, destination: &Destination) -> Option<KeyMetadata> {
        let mut state = self.lock();
        let index = *state.scripts.get(&script_for_destination(destination))?;
        let provider = state.signing_provider(index, None)?;
        // Core asks for the origin of the null identifier, which no provider has.
        let key_id = key_for_destination(&provider, destination)?;
        Some(KeyMetadata {
            create_time: time(state.descriptor.creation_time),
            key_origin: provider.get_key_origin(&key_id)?,
        })
    }

    fn get_solving_provider(&self, script: &Script) -> Option<FlatSigningProvider> {
        self.provider_for_script(script, None)
    }

    fn can_provide(&self, script: &Script, _data: &mut SignatureData) -> bool {
        self.is_mine(script)
    }

    fn sign_transaction(
        &self,
        storage: &dyn WalletStorage,
        transaction: &mut Transaction,
        coins: &BTreeMap<OutPoint, TxOut>,
        sighash_type: i32,
        errors: &mut BTreeMap<usize, InputError>,
    ) -> bool {
        crate::signing::sign_transaction(self, storage, transaction, coins, sighash_type, errors)
    }

    fn sign_message(
        &self,
        storage: &dyn WalletStorage,
        message: &[u8],
        pub_key_hash: &[u8; 20],
    ) -> Result<String, SigningError> {
        crate::signing::sign_message(self, storage, message, pub_key_hash)
    }

    fn fill_psbt(
        &self,
        storage: &dyn WalletStorage,
        psbt: &mut PartiallySignedTransaction,
        data: &PrecomputedTransactionData,
        options: &PsbtFillOptions,
    ) -> Result<usize, PsbtError> {
        crate::signing::fill_psbt(self, storage, psbt, data, options)
    }

    fn get_id(&self) -> DescriptorId {
        self.id
    }

    fn get_script_pub_keys(&self) -> BTreeSet<Script> {
        self.get_script_pub_keys_from(0)
    }
}
