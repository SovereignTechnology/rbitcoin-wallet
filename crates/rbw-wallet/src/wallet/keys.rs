//! The key managers of a wallet (`core:src/wallet/wallet.cpp`) and what
//! they ask of it.
//!
//! Core's sets of managers are ordered by their addresses in memory. Ours are ordered by identifier.

use std::collections::BTreeSet;
use std::sync::Arc;

use rbw_descriptor::{ExtPubKeySet, FlatSigningProvider, OutputType};
use rbw_keys::{AddressParams, Destination, ExtKey, ExtPubKey, Key, KeyId, Script, SecretBytes};
use rbw_spkm::{
    DescriptorScriptPubKeyMan, ScriptPubKeyMan, SigningError, SpkmError, WalletDescriptor,
    WalletStorage, write_descriptor_cache_items,
};
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::log::Log;
use rbw_walletdb::records::{self, DescriptorId, Purpose};
use rbw_walletdb::sqlite::Database;
use rbw_walletdb::wallet_batch::WalletBatch;

use super::{State, Storage};
use crate::error::WalletError;

/// A manager, shared with those who work with it.
pub type Manager = Arc<DescriptorScriptPubKeyMan>;

/// `HDKeyFilter` (`core:src/wallet/wallet.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdKeyFilter {
    /// Every manager.
    All,
    /// Those that are active.
    Active,
    /// Those of descriptors without scripts.
    UnusedKey,
}

/// `GetHDPubKeys`' map: each extended public key, in Core's order, with its managers.
pub type HdPubKeys = Vec<(ExtPubKey, Vec<Manager>)>;

impl WalletStorage for Storage {
    fn log_name(&self) -> String {
        super::Shared::log_name(self)
    }

    fn log(&self) -> &Log {
        &self.log
    }

    fn database(&self) -> &Database {
        Storage::database(self)
    }

    fn is_wallet_flag_set(&self, flag: u64) -> bool {
        self.is_flag_set(flag)
    }

    fn unset_blank_wallet_flag(&self, batch: &mut WalletBatch<'_>) -> Result<(), SpkmError> {
        self.unset_flag(batch, WalletFlags::BLANK)
            .map_err(|error| SpkmError::Exception(error.to_string()))
    }

    fn with_encryption_key(&self, callback: &mut dyn FnMut(&SecretBytes) -> bool) -> bool {
        callback(&self.master_key.borrow())
    }

    fn has_encryption_keys(&self) -> bool {
        Storage::has_encryption_keys(self)
    }

    fn is_locked(&self) -> bool {
        Storage::is_locked(self)
    }

    fn top_up_callback(&self, scripts: &BTreeSet<Script>, manager: DescriptorId) {
        self.cache_new_script_pub_keys(scripts, manager);
    }

    fn params(&self) -> &'static AddressParams {
        self.params
    }

    fn notify_first_key_time_changed(&self, manager: DescriptorId, birth_time: i64) {
        if self.connected.borrow().contains(&manager) {
            self.maybe_update_birth_time(birth_time);
        }
    }
}

/// The type of a record, for one that has records: all but [`OutputType::Unknown`].
pub(crate) fn record_type(output_type: OutputType) -> Option<records::OutputType> {
    Some(match output_type {
        OutputType::Legacy => records::OutputType::Legacy,
        OutputType::P2shSegwit => records::OutputType::P2shSegwit,
        OutputType::Bech32 => records::OutputType::Bech32,
        OutputType::Bech32m => records::OutputType::Bech32m,
        OutputType::Unknown => return None,
    })
}

/// The type of a record.
pub(crate) fn output_type(record: records::OutputType) -> OutputType {
    match record {
        records::OutputType::Legacy => OutputType::Legacy,
        records::OutputType::P2shSegwit => OutputType::P2shSegwit,
        records::OutputType::Bech32 => OutputType::Bech32,
        records::OutputType::Bech32m => OutputType::Bech32m,
    }
}

/// What a wallet without the flag `DESCRIPTORS` answers where Core asserts.
fn need_descriptors(st: &Storage) -> Result<(), WalletError> {
    if st.is_flag_set(WalletFlags::DESCRIPTORS) {
        Ok(())
    } else {
        Err(WalletError::internal("Not a descriptor wallet"))
    }
}

impl State {
    /// `GetAllScriptPubKeyMans`.
    pub fn all_script_pub_key_mans(&self) -> Vec<Manager> {
        self.managers.values().map(Arc::clone).collect()
    }

    /// `GetScriptPubKeyMan(OutputType, bool)`.
    pub fn script_pub_key_man(&self, output_type: OutputType, internal: bool) -> Option<Manager> {
        let active = if internal {
            &self.internal
        } else {
            &self.external
        };
        self.managers.get(active.get(&output_type)?).map(Arc::clone)
    }

    /// `GetScriptPubKeyMan(uint256)`.
    pub fn script_pub_key_man_by_id(&self, id: &DescriptorId) -> Option<Manager> {
        self.managers.get(id).map(Arc::clone)
    }

    fn active_ids(&self) -> BTreeSet<DescriptorId> {
        self.external
            .values()
            .chain(self.internal.values())
            .copied()
            .collect()
    }

    /// `GetActiveScriptPubKeyMans` (`core:src/wallet/wallet.cpp:3453-3465`).
    pub fn active_script_pub_key_mans(&self) -> Vec<Manager> {
        self.active_ids()
            .iter()
            .filter_map(|id| self.script_pub_key_man_by_id(id))
            .collect()
    }

    /// `IsActiveScriptPubKeyMan`.
    pub fn is_active_script_pub_key_man(&self, id: &DescriptorId) -> bool {
        self.active_ids().contains(id)
    }

    /// `GetScriptPubKeyMans` (`core:src/wallet/wallet.cpp:3497-3510`).
    pub fn script_pub_key_mans(&self, st: &Storage, script: &Script) -> Vec<Manager> {
        let ids: BTreeSet<DescriptorId> = st
            .cached_spks
            .borrow()
            .get(script)
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default();
        ids.iter()
            .filter_map(|id| self.script_pub_key_man_by_id(id))
            .collect()
    }

    /// `GetSolvingProvider` (`core:src/wallet/wallet.cpp:3520-3537`).
    pub fn solving_provider(&self, st: &Storage, script: &Script) -> Option<FlatSigningProvider> {
        let first = st.cached_spks.borrow().get(script)?.first().copied()?;
        self.managers.get(&first)?.get_solving_provider(script)
    }

    /// `GetWalletDescriptors` (`core:src/wallet/wallet.cpp:3539-3549`).
    pub fn wallet_descriptors(&self, st: &Storage, script: &Script) -> Vec<WalletDescriptor> {
        self.script_pub_key_mans(st, script)
            .iter()
            .map(|manager| manager.get_wallet_descriptor())
            .collect()
    }

    /// `HaveCryptedKeys`.
    pub fn have_crypted_keys(&self) -> bool {
        self.managers
            .values()
            .any(|manager| manager.have_crypted_keys())
    }

    /// `AddScriptPubKeyMan` (`core:src/wallet/wallet.cpp:3561-3569`).
    pub(crate) fn add_script_pub_key_man(
        &mut self,
        st: &Storage,
        manager: DescriptorScriptPubKeyMan,
    ) -> Manager {
        let manager = Arc::new(manager);
        self.managers.insert(manager.get_id(), Arc::clone(&manager));
        st.maybe_update_birth_time(manager.get_time_first_key());
        manager
    }

    /// `ConnectScriptPubKeyManNotifiers` (`core:src/wallet/wallet.cpp:3613-3623`).
    pub(crate) fn connect_script_pub_key_man_notifiers(&self, st: &Storage) {
        st.connected.borrow_mut().extend(self.active_ids());
    }

    /// `IsHDEnabled` (`core:src/wallet/wallet.cpp:1746-1755`).
    pub fn is_hd_enabled(&self) -> bool {
        let active = self.active_script_pub_key_mans();
        !active.is_empty() && active.iter().all(|manager| manager.is_hd_enabled())
    }

    /// `CanGetAddresses` (`core:src/wallet/wallet.cpp:1757-1768`).
    pub fn can_get_addresses(&self, internal: bool) -> bool {
        OutputType::ALL.into_iter().any(|output_type| {
            self.script_pub_key_man(output_type, internal)
                .is_some_and(|manager| manager.can_get_addresses(internal))
        })
    }

    /// `KeypoolCountExternalKeys` (`core:src/wallet/wallet.cpp:2607-2617`).
    pub fn keypool_count_external_keys(&self) -> u32 {
        self.external
            .values()
            .filter_map(|id| self.managers.get(id))
            .fold(0, |sum, manager| {
                manager.get_key_pool_size().saturating_add(sum)
            })
    }

    /// `GetKeyPoolSize` (`core:src/wallet/wallet.cpp:2619-2628`).
    pub fn key_pool_size(&self) -> u32 {
        self.active_script_pub_key_mans()
            .iter()
            .fold(0, |sum, manager| {
                manager.get_key_pool_size().saturating_add(sum)
            })
    }

    /// `TopUpKeyPool` (`core:src/wallet/wallet.cpp:2630-2638`).
    pub fn top_up_key_pool(&self, st: &Storage, size: u32) -> Result<bool, WalletError> {
        let mut done = true;
        for manager in self.active_script_pub_key_mans() {
            done &= manager.top_up(st, size)?;
        }
        Ok(done)
    }

    /// `GetNewDestination` (`core:src/wallet/wallet.cpp:2640-2654`). The inner error is Core's text.
    pub fn new_destination(
        &mut self,
        st: &Storage,
        output_type: OutputType,
        label: &[u8],
    ) -> Result<Result<Destination, String>, WalletError> {
        let Some(manager) = self.script_pub_key_man(output_type, false) else {
            return Ok(Err(no_addresses(output_type)));
        };
        let destination = match manager.get_new_destination(st, output_type) {
            Ok(destination) => destination,
            Err(SpkmError::Failed(text)) => return Ok(Err(text)),
            Err(error) => return Err(error.into()),
        };
        let _ = self.set_address_book(st, &destination, label, Some(Purpose::Receive))?;
        Ok(Ok(destination))
    }

    /// `GetNewChangeDestination` (`core:src/wallet/wallet.cpp:2656-2665`), through `ReserveDestination` (`:2720-2753`). The inner error is
    /// Core's text.
    pub fn new_change_destination(
        &self,
        st: &Storage,
        output_type: OutputType,
    ) -> Result<Result<Destination, String>, WalletError> {
        let Some(manager) = self.script_pub_key_man(output_type, true) else {
            return Ok(Err(no_addresses(output_type)));
        };
        match manager.get_reserved_destination(st, output_type, true) {
            Ok((destination, index)) => {
                manager.keep_destination(index, output_type);
                Ok(Ok(destination))
            }
            Err(SpkmError::Failed(text)) => Ok(Err(text)),
            Err(error) => Err(error.into()),
        }
    }

    /// `SignMessage` (`core:src/wallet/wallet.cpp:2283-2294`).
    pub fn sign_message(
        &self,
        st: &Storage,
        message: &[u8],
        pub_key_hash: &[u8; 20],
    ) -> Result<String, SigningError> {
        let script = rbw_keys::script_for_destination(&Destination::PubKeyHash(*pub_key_hash));
        let mut data = rbw_keys::signature_data::SignatureData::default();
        self.managers
            .values()
            .find(|manager| manager.can_provide(&script, &mut data))
            .ok_or(SigningError::PrivateKeyNotAvailable)?
            .sign_message(st, message, pub_key_hash)
    }

    /// `SetupDescriptorScriptPubKeyMan` (`core:src/wallet/wallet.cpp:3636-3648`), in the caller's transaction.
    pub fn setup_descriptor_script_pub_key_man(
        &mut self,
        st: &Storage,
        batch: &mut WalletBatch<'_>,
        master_key: &ExtKey,
        output_type: OutputType,
        internal: bool,
    ) -> Result<Manager, WalletError> {
        if st.is_locked() {
            return Err(WalletError::Exception(
                "SetupDescriptorScriptPubKeyMan: Wallet is locked, cannot setup new descriptors"
                    .to_owned(),
            ));
        }
        let manager = DescriptorScriptPubKeyMan::generate_new_single_sig(
            st,
            batch,
            st.args.keypool_size,
            master_key,
            output_type,
            internal,
            u64::try_from(st.host.time()).unwrap_or_default(),
        )?;
        let manager = self.add_script_pub_key_man(st, manager);
        self.add_active_script_pub_key_man_with_db(
            st,
            batch,
            manager.get_id(),
            output_type,
            internal,
        )?;
        Ok(manager)
    }

    /// `SetupOwnDescriptorScriptPubKeyMans` (`core:src/wallet/wallet.cpp:3660-3674`): eight managers below a new master key. Not on a chain
    /// where private keys are refused.
    pub(crate) fn setup_own_descriptor_script_pub_key_mans(
        &mut self,
        st: &Storage,
        batch: &mut WalletBatch<'_>,
    ) -> Result<(), WalletError> {
        let master_key = new_master_key(st)?;
        for internal in [false, true] {
            for output_type in OutputType::ALL {
                self.setup_descriptor_script_pub_key_man(
                    st,
                    batch,
                    &master_key,
                    output_type,
                    internal,
                )?;
            }
        }
        Ok(())
    }

    /// `SetupWalletGeneration` (`core:src/wallet/wallet.cpp:3726-3736`), with `SetupDescriptorScriptPubKeyMans` (`:3676-3686`).
    pub(crate) fn setup_wallet_generation(&mut self, st: &Storage) -> Result<(), WalletError> {
        if st.is_flag_set(WalletFlags::EXTERNAL_SIGNER) {
            return self.setup_signer_script_pub_key_mans(st);
        }
        if st.is_flag_set(WalletFlags::BLANK) || st.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS) {
            return Ok(());
        }
        if st.run_within_txn(|batch| {
            self.setup_own_descriptor_script_pub_key_mans(st, batch)?;
            Ok(true)
        })? {
            Ok(())
        } else {
            Err(WalletError::Exception(
                "Error: cannot process db transaction for descriptors setup".to_owned(),
            ))
        }
    }

    /// `AddActiveScriptPubKeyMan` (`core:src/wallet/wallet.cpp:3738-3742`).
    pub fn add_active_script_pub_key_man(
        &mut self,
        st: &Storage,
        id: DescriptorId,
        output_type: OutputType,
        internal: bool,
    ) -> Result<(), WalletError> {
        let mut batch = st.batch()?;
        self.add_active_script_pub_key_man_with_db(st, &mut batch, id, output_type, internal)
    }

    /// `AddActiveScriptPubKeyManWithDb` (`core:src/wallet/wallet.cpp:3744-3750`).
    pub fn add_active_script_pub_key_man_with_db(
        &mut self,
        st: &Storage,
        batch: &mut WalletBatch<'_>,
        id: DescriptorId,
        output_type: OutputType,
        internal: bool,
    ) -> Result<(), WalletError> {
        let written = record_type(output_type)
            .is_some_and(|record| batch.write_active_spk(record, id, internal).is_ok());
        if !written {
            return Err(WalletError::Exception(
                "AddActiveScriptPubKeyManWithDb: writing active ScriptPubKeyMan id failed"
                    .to_owned(),
            ));
        }
        self.load_active_script_pub_key_man(st, id, output_type, internal)
    }

    /// `LoadActiveScriptPubKeyMan` (`core:src/wallet/wallet.cpp:3752-3770`). Core asserts that the wallet is of descriptors, and throws when
    /// there is no such manager.
    pub(crate) fn load_active_script_pub_key_man(
        &mut self,
        st: &Storage,
        id: DescriptorId,
        output_type: OutputType,
        internal: bool,
    ) -> Result<(), WalletError> {
        need_descriptors(st)?;
        // The identifier is the hash of a descriptor.
        st.wallet_log_private(format!(
            "Setting spkMan to active: id = {id}, type = {}, internal = {internal}",
            output_type.name()
        ));
        if !self.managers.contains_key(&id) {
            return Err(WalletError::Exception("map::at".to_owned()));
        }
        let (own, other) = if internal {
            (&mut self.internal, &mut self.external)
        } else {
            (&mut self.external, &mut self.internal)
        };
        own.insert(output_type, id);
        if other.get(&output_type) == Some(&id) {
            other.remove(&output_type);
        }
        Ok(())
    }

    /// `DeactivateScriptPubKeyMan` (`core:src/wallet/wallet.cpp:3772-3787`).
    pub fn deactivate_script_pub_key_man(
        &mut self,
        st: &Storage,
        id: DescriptorId,
        output_type: OutputType,
        internal: bool,
    ) -> Result<(), WalletError> {
        let active = if internal {
            &mut self.internal
        } else {
            &mut self.external
        };
        if active.get(&output_type) != Some(&id) {
            return Ok(());
        }
        st.wallet_log_private(format!(
            "Deactivate spkMan: id = {id}, type = {}, internal = {internal}",
            output_type.name()
        ));
        let erased = record_type(output_type).is_some_and(|record| match st.batch() {
            Ok(mut batch) => batch.erase_active_spk(record, internal).is_ok(),
            Err(_) => false,
        });
        if !erased {
            return Err(WalletError::Exception(
                "DeactivateScriptPubKeyMan: erasing active ScriptPubKeyMan id failed".to_owned(),
            ));
        }
        active.remove(&output_type);
        Ok(())
    }

    /// `GetDescriptorScriptPubKeyMan` (`core:src/wallet/wallet.cpp:3789-3801`).
    pub fn descriptor_script_pub_key_man(&self, descriptor: &WalletDescriptor) -> Option<Manager> {
        self.managers
            .values()
            .find(|manager| manager.has_wallet_descriptor(descriptor))
            .map(Arc::clone)
    }

    /// `IsInternalScriptPubKeyMan` (`core:src/wallet/wallet.cpp:3803-3820`). Core asserts that an active manager's descriptor has a type.
    pub fn is_internal_script_pub_key_man(&self, id: &DescriptorId) -> Option<bool> {
        if !self.is_active_script_pub_key_man(id) {
            return None;
        }
        let output_type = self
            .managers
            .get(id)?
            .get_wallet_descriptor()
            .descriptor()
            .output_type()?;
        Some(self.internal.get(&output_type) == Some(id))
    }

    /// `AddWalletDescriptor` (`core:src/wallet/wallet.cpp:3822-3874`). The inner error is Core's text.
    ///
    /// Core writes the cache of a new descriptor a second time, outside its transaction; so does this.
    pub fn add_wallet_descriptor(
        &mut self,
        st: &Storage,
        descriptor: &WalletDescriptor,
        provider: &FlatSigningProvider,
        label: &[u8],
        internal: bool,
    ) -> Result<Result<Manager, String>, WalletError> {
        need_descriptors(st)?;
        let manager = match self.descriptor_script_pub_key_man(descriptor) {
            Some(manager) => {
                st.wallet_log_private(format!(
                    "Update existing descriptor: {}",
                    descriptor.descriptor().to_string().expose()
                ));
                match manager.update_wallet_descriptor(st, descriptor, provider) {
                    Ok(()) => manager,
                    Err(SpkmError::Failed(text)) => return Ok(Err(text)),
                    Err(error) => return Err(error.into()),
                }
            }
            None => {
                let manager = DescriptorScriptPubKeyMan::create_from_import(
                    st,
                    descriptor.clone(),
                    st.args.keypool_size,
                    provider,
                )?;
                let manager = self.add_script_pub_key_man(st, manager);
                let mut batch = st.batch()?;
                if write_descriptor_cache_items(&mut batch, manager.get_id(), &descriptor.cache)
                    .is_err()
                {
                    return Ok(Err("Unable to write descriptor cache".to_owned()));
                }
                manager
            }
        };

        if !descriptor.descriptor().is_range() && descriptor.descriptor().has_scripts() {
            let scripts = manager.get_script_pub_keys();
            if scripts.is_empty() {
                return Ok(Err(
                    "Could not generate scriptPubKeys (cache is empty)".to_owned()
                ));
            }
            if !internal {
                for script in &scripts {
                    let (known, destination) = rbw_keys::extract_destination(script);
                    if known {
                        let _ =
                            self.set_address_book(st, &destination, label, Some(Purpose::Receive))?;
                    }
                }
            }
        }
        manager.write_descriptor(st)?;
        self.mark_dirty();
        Ok(Ok(manager))
    }

    /// `GetHDPubKeys` (`core:src/wallet/wallet.cpp:4573-4594`).
    pub fn hd_pub_keys(&self, st: &Storage, filter: HdKeyFilter) -> Result<HdPubKeys, WalletError> {
        need_descriptors(st)?;
        let managers = if filter == HdKeyFilter::Active {
            self.active_script_pub_key_mans()
        } else {
            self.all_script_pub_key_mans()
        };
        let mut result: HdPubKeys = Vec::new();
        for manager in managers {
            let descriptor = manager.get_wallet_descriptor();
            if filter == HdKeyFilter::UnusedKey && descriptor.descriptor().has_scripts() {
                continue;
            }
            let mut pub_keys = BTreeSet::new();
            let mut xpubs = ExtPubKeySet::default();
            descriptor.descriptor().pub_keys(&mut pub_keys, &mut xpubs);
            for xpub in xpubs.as_slice() {
                match result.binary_search_by(|(other, _)| other.compare(xpub)) {
                    Ok(at) => {
                        if let Some((_, managers)) = result.get_mut(at) {
                            managers.push(Arc::clone(&manager));
                        }
                    }
                    Err(at) => result.insert(at, (xpub.clone(), vec![Arc::clone(&manager)])),
                }
            }
        }
        Ok(result)
    }

    /// `GetKey` (`core:src/wallet/wallet.cpp:4596-4609`).
    pub fn key(&self, st: &Storage, id: &KeyId) -> Result<Option<Key>, WalletError> {
        need_descriptors(st)?;
        Ok(self
            .managers
            .values()
            .find_map(|manager| manager.get_key(st, id)))
    }

    /// `GetExtKey` (`core:src/wallet/wallet.cpp:4611-4617`).
    pub fn ext_key(&self, st: &Storage, xpub: &ExtPubKey) -> Result<Option<ExtKey>, WalletError> {
        Ok(self
            .key(st, &xpub.pub_key.id())?
            .map(|key| ExtKey::from_ext_pub_key(xpub, key)))
    }
}

/// The master key of a new key as the seed, as `addhdkey` (`core:src/wallet/rpc/wallet.cpp:868-869`) and
/// `SetupOwnDescriptorScriptPubKeyMans` make one. None where private keys are refused.
pub(crate) fn new_master_key(st: &Storage) -> Result<ExtKey, WalletError> {
    if !st.private_keys_allowed() {
        return Err(SpkmError::PrivateKeysRefused.into());
    }
    let host = &st.host;
    let Ok(seed) = Key::generate(true, |bytes| {
        host.random(bytes);
        Ok::<(), std::convert::Infallible>(())
    });
    ExtKey::from_seed(seed.expose_secret())
        .ok_or(WalletError::Internal("The seed gives no master key"))
}

/// `Error: No %s addresses available.`
pub(crate) fn no_addresses(output_type: OutputType) -> String {
    format!("Error: No {} addresses available.", output_type.name())
}
