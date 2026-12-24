//! `RestoreWallet` (`core:src/wallet/wallet.cpp:459-535`). There is no migration, so that the wallet always has a name and is loaded.

use std::path::Path;
use std::sync::Arc;

use rbw_ipc::WalletPlace;
use rbw_walletdb::error::DatabaseError;
use rbw_walletdb::rails::{Backup, check_backup, restore_file};

use super::create::{Failure, FileOptions, Status, refused};
use super::{Environment, Options, Wallet};
use crate::error::WalletError;

fn failed(error: DatabaseError) -> Failure {
    refused(error.status.into(), error.text)
}

impl FileOptions {
    /// What Core looks at before it makes anything (`core:src/wallet/wallet.cpp:461-500`).
    pub(crate) fn check_restore(&self, name: &[u8], backup: &Backup<'_>) -> Result<&Path, Failure> {
        if name.is_empty() {
            return Err(refused(Status::NewUnnamed, "Wallet name cannot be empty"));
        }
        let Some(target) = &self.restore_to else {
            return Err(WalletError::internal("This process restores no wallet").into());
        };
        check_backup(backup, target).map_err(failed)?;
        Ok(target)
    }
}

impl Wallet {
    /// The wallet of a backup, up to the setting. When it cannot be loaded, nothing stays of it.
    ///
    /// What is wrong with the name, or that the wallet is being loaded, is Core's error after the copy. It is said before
    /// one is made (WF-007).
    pub fn restore(
        env: Environment,
        options: &Options<'_>,
        file: &FileOptions,
        backup: Backup<'_>,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<Self>, Failure> {
        let target = file.check_restore(&env.name, &backup)?;
        match &file.place {
            WalletPlace::Refused { .. } => return Self::load(env, options, file, warnings),
            WalletPlace::Folder(folder) if folder != target => {
                return Err(WalletError::internal("The wallet has two places").into());
            }
            WalletPlace::Folder(_) => {}
        }
        let (rails, settings) = (file.rails(&env.name), file.settings(&env));
        let restored = restore_file(backup, target, &rails, &settings).map_err(failed)?;
        let log = env.log.clone();
        let loaded = Self::load(env, options, file, warnings);
        if loaded.is_err()
            && let Err(error) = restored.remove()
        {
            log.warning(format!(
                "What was restored of a wallet that cannot be loaded cannot be removed: {error}"
            ));
        }
        loaded
    }
}
