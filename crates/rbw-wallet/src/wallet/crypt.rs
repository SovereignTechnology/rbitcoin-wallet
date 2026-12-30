//! The encryption of a wallet (`core:src/wallet/wallet.cpp:552-563`, `:626-677`, `:850-923`, `:3412-3451`).

use std::sync::PoisonError;
use std::time::Duration;

use rbw_keys::SecretBytes;
use rbw_spkm::crypter::{
    DEFAULT_DERIVE_ITERATIONS, WALLET_CRYPTO_KEY_SIZE, WALLET_CRYPTO_SALT_SIZE, decrypt_master_key,
    encrypt_master_key,
};
use rbw_spkm::{KeyingMaterial, ScriptPubKeyMan};
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::records::MasterKey;

use super::{State, Storage, Store, Wallet};
use crate::error::WalletError;

impl Storage {
    /// `Lock` (`core:src/wallet/wallet.cpp:3421-3436`): false for a wallet without encryption keys.
    pub fn lock_keys(&self) -> bool {
        if !self.has_encryption_keys() {
            return false;
        }
        // The old key is wiped when it is dropped.
        drop(self.master_key.replace(SecretBytes::new(Vec::new())));
        true
    }
}

impl State {
    /// `Unlock(CKeyingMaterial)` (`core:src/wallet/wallet.cpp:3438-3451`).
    fn unlock_with_key(&self, st: &Storage, key: &KeyingMaterial) -> Result<bool, WalletError> {
        for manager in self.managers.values() {
            if !manager.check_decryption_key(st, key)? {
                return Ok(false);
            }
        }
        st.master_key.replace(key.clone());
        Ok(true)
    }

    /// `Unlock(SecureString)` (`core:src/wallet/wallet.cpp:626-645`).
    pub fn unlock(&mut self, st: &Storage, passphrase: &[u8]) -> Result<bool, WalletError> {
        let master_keys: Vec<MasterKey> = st.master_keys.borrow().values().cloned().collect();
        for master_key in &master_keys {
            let Some(key) = decrypt_master_key(passphrase, master_key) else {
                continue;
            };
            if self.unlock_with_key(st, &key)? {
                self.upgrade_descriptor_cache(st)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `UpgradeDescriptorCache` (`core:src/wallet/wallet.cpp:552-563`).
    pub(crate) fn upgrade_descriptor_cache(&self, st: &Storage) -> Result<(), WalletError> {
        if !st.is_flag_set(WalletFlags::DESCRIPTORS)
            || st.is_locked()
            || st.is_flag_set(WalletFlags::LAST_HARDENED_XPUB_CACHED)
        {
            return Ok(());
        }
        for manager in self.managers.values() {
            manager.upgrade_descriptor_cache(st)?;
        }
        let mut batch = st.batch()?;
        st.set_flag(&mut batch, WalletFlags::LAST_HARDENED_XPUB_CACHED)
    }
}

impl Wallet {
    /// `Lock`, until `walletpassphrase` is called.
    pub fn lock_until_passphrase(&self) {
        let _relock = self.relock_guard();
        let mut guard = self.lock();
        let (st, state) = guard.split();
        st.lock_keys();
        state.relock_time = 0;
        state.relock_at = None;
    }

    /// What `walletpassphrase` has Core's scheduler do (`core:src/wallet/rpc/encrypt.cpp:94-110`): locks the keys when their time is over. The
    /// clock is the steady one, as the scheduler's is.
    pub fn relock_if_due(&self) {
        let due = |state: &State| {
            state
                .relock_at
                .is_some_and(|at| at <= self.host.steady_millis())
        };
        // A rescan holds the other lock for as long as it goes on.
        if !due(&self.lock().state) {
            return;
        }
        let _relock = self.relock_guard();
        let mut guard = self.lock();
        let (st, state) = guard.split();
        if due(state) {
            st.lock_keys();
            state.relock_time = 0;
            state.relock_at = None;
        }
    }

    /// `m_relock_mutex`, held. Before `cs_wallet`.
    pub fn relock_guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.relock_mutex
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// `m_unlock_mutex`, held. Before `m_relock_mutex`.
    pub fn unlock_guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.unlock_mutex
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn encrypt_key(&self, passphrase: &[u8], key: &KeyingMaterial, into: &mut MasterKey) -> bool {
        encrypt_master_key(passphrase, key, into, &mut || {
            Duration::from_millis(self.host.steady_millis())
        })
    }

    /// `EncryptWallet` (`core:src/wallet/wallet.cpp:850-923`). Core asserts that the wallet is of descriptors. Where Core stops the process,
    /// with keys that are encrypted in memory and not in the file, this is [`WalletError::Fatal`].
    ///
    /// Afterwards the file is closed and opened again, so that nothing of the plain keys stays in the journal (`spec/05` WF-178).
    ///
    /// It is [`WalletError::Fatal`] as well when the encrypted keys are written and the new descriptors cannot be: a process that
    /// went on would have those in memory and not in the file (`spec/05` WF-179).
    pub fn encrypt(&self, passphrase: &[u8]) -> Result<bool, WalletError> {
        if !self.is_flag_set(WalletFlags::DESCRIPTORS) {
            return Err(WalletError::internal("Not a descriptor wallet"));
        }
        let _relock = self.relock_guard();
        let mut guard = self.lock();
        let (st, state) = guard.split();
        if st.has_encryption_keys() {
            return Ok(false);
        }
        let mut plain = zeroize::Zeroizing::new(vec![0; WALLET_CRYPTO_KEY_SIZE]);
        self.host.random(&mut plain);
        let plain = KeyingMaterial::new(plain.to_vec());
        let mut salt = vec![0; WALLET_CRYPTO_SALT_SIZE];
        self.host.random(&mut salt);
        let mut master_key = MasterKey {
            crypted_key: SecretBytes::new(Vec::new()),
            salt,
            derivation_method: 0,
            derive_iterations: DEFAULT_DERIVE_ITERATIONS,
            other_derivation_parameters: Vec::new(),
        };
        if !self.encrypt_key(passphrase, &plain, &mut master_key) {
            return Ok(false);
        }
        self.wallet_log(format!(
            "Encrypting Wallet with an nDeriveIterations of {}",
            master_key.derive_iterations
        ));

        // The keys leave the file with the second `VACUUM`, below. When there is no room for the first one, nothing has
        // been changed yet. After it, the file holds each key once, where it is overwritten (`spec/05` WF-179).
        if st.database().overwrite_deleted().is_err() || !st.rewrite() {
            return Ok(false);
        }
        if !st.copies_go_with(&master_key) {
            return Ok(false);
        }
        let id = st
            .master_keys
            .borrow()
            .last_key_value()
            .map_or(1, |(id, _)| id.saturating_add(1));
        {
            let mut batch = st.batch()?;
            if batch.txn_begin().is_err() {
                return Ok(false);
            }
            // Core does not look whether the record was written, and stops when the transaction cannot be committed.
            if batch.write_master_key(id, &master_key).is_err() {
                let _ = batch.txn_abort();
                return Ok(false);
            }
            for manager in state.managers.values() {
                if !manager.encrypt(&plain, &mut batch) {
                    let _ = batch.txn_abort();
                    return Err(WalletError::Fatal(
                        "The wallet's keys could not all be encrypted",
                    ));
                }
            }
            if batch.txn_commit().is_err() {
                return Err(WalletError::Fatal(
                    "The wallet's encrypted keys could not be written",
                ));
            }
        }
        st.master_keys.borrow_mut().insert(id, master_key);

        // The file holds the encrypted keys from here: whatever fails next, the keys end locked, and the copy from
        // before the first write, which holds them unencrypted, goes (`spec/06` SE-084).
        st.delete_copies();
        st.lock_keys();
        let has_new_keys = matches!(state.unlock(st, passphrase), Ok(true))
            && state.setup_wallet_generation(st).is_ok();
        st.lock_keys();
        // When this one fails, the wallet is encrypted all the same, and `debug.log` has a warning (`spec/05` WF-031).
        let _ = st.rewrite();
        // Without new keys it stays closed: a call that waits for the lock would write what belongs to descriptors that the file
        // does not have.
        let closed = if !has_new_keys {
            st.database().close_with_journal()
        } else if let Store::File(open) = &st.store {
            open.close_and_reopen()
        } else {
            Ok(())
        };
        if let Err(error) = &closed {
            // It can be that the journal is still there, with plain keys.
            self.log.warning(format!("[{}] {error}", self.log_name()));
        }
        match (has_new_keys, closed) {
            (true, Ok(())) => Ok(true),
            (true, Err(_)) => Err(WalletError::Fatal(
                "The wallet file could not be opened again after it was encrypted",
            )),
            (false, _) => Err(WalletError::Fatal(
                "The wallet is encrypted now, but new keys could not be made for it. It still has the keys from before",
            )),
        }
    }

    /// `ChangeWalletPassphrase` (`core:src/wallet/wallet.cpp:647-677`).
    pub fn change_passphrase(&self, old: &[u8], new: &[u8]) -> Result<bool, WalletError> {
        let _relock = self.relock_guard();
        let mut guard = self.lock();
        let (st, state) = guard.split();
        let was_locked = st.is_locked();
        st.lock_keys();
        let master_keys: Vec<(u32, MasterKey)> = st
            .master_keys
            .borrow()
            .iter()
            .map(|(id, key)| (*id, key.clone()))
            .collect();
        for (id, mut master_key) in master_keys {
            let Some(plain) = decrypt_master_key(old, &master_key) else {
                return Ok(false);
            };
            if !state.unlock_with_key(st, &plain)? {
                continue;
            }
            if !self.encrypt_key(new, &plain, &mut master_key) {
                return Ok(false);
            }
            self.wallet_log(format!(
                "Wallet passphrase changed to an nDeriveIterations of {}",
                master_key.derive_iterations
            ));
            // Without that a process that dies in the middle leaves the copies. The user is not kept from a new passphrase for
            // it: the copies go below in any case. But when they had to go before and are still there, the sidecar can say
            // so by the key that would go now, and the next load would believe that this one was never written.
            if !st.copies_go_with(&master_key) && st.owes_deletion() {
                if was_locked {
                    st.lock_keys();
                }
                return Err(WalletError::Database(
                    "The passphrase was not changed: copies of the wallet from before are still to be deleted, and that \
                     could not be written down"
                        .to_owned(),
                ));
            }
            // Core does not look whether it was written, and says that the passphrase was changed. The next load would
            // want the old one.
            let written = st.write_master_key(id, &master_key);
            if was_locked {
                st.lock_keys();
            }
            if !written {
                return Err(WalletError::Database(
                    "The passphrase was not changed: the new one could not be written to the wallet file"
                        .to_owned(),
                ));
            }
            st.master_keys.borrow_mut().insert(id, master_key);
            st.delete_copies();
            return Ok(true);
        }
        Ok(false)
    }
}
