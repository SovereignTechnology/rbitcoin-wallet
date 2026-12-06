//! What a key manager needs of its wallet: `WalletStorage` (`core:src/wallet/scriptpubkeyman.h:40-58`).

use std::collections::BTreeSet;

use rbw_keys::{AddressParams, Script, SecretBytes, params};
use rbw_walletdb::log::Log;
use rbw_walletdb::records::DescriptorId;
use rbw_walletdb::sqlite::Database;
use rbw_walletdb::wallet_batch::WalletBatch;

use crate::SpkmError;

/// What a key manager needs of its wallet: `WalletStorage` (`core:src/wallet/scriptpubkeyman.h:40-58`).
///
/// Core's managers keep a reference to their wallet. Here it is an argument of every function that needs it, so a wallet
/// can own its managers.
///
/// # Locks
///
/// The order is Core's: the wallet's lock, then the manager's, then the database. Whoever calls a manager holds the
/// wallet's lock, and gives it a `WalletStorage` that works under that lock and never takes it: Core's lock is recursive,
/// one of Rust's is not. A manager calls the functions here with its own lock held. So none of them may call that manager.
///
/// No batch of the caller's may have a transaction during a call, except the one the function is given: there is one
/// writer, and a second one is refused (`rbw_walletdb::sqlite::BatchError::Busy`) where Core waits for ever.
pub trait WalletStorage {
    /// `LogName`: the wallet's name as log lines have it.
    fn log_name(&self) -> String;

    /// Where log lines go. The manager puts `[name] ` in front of those of `WalletLogPrintf`, as Core's does. No line has a
    /// key, a script, an address or a descriptor in it.
    fn log(&self) -> &Log;

    /// `GetDatabase`.
    fn database(&self) -> &Database;

    /// `IsWalletFlagSet`. The flags are the constants of [`rbw_walletdb::flags::WalletFlags`].
    fn is_wallet_flag_set(&self, flag: u64) -> bool;

    /// `UnsetBlankWalletFlag`. An error is Core's exception (`core:src/wallet/wallet.cpp:1782-1789`).
    fn unset_blank_wallet_flag(&self, batch: &mut WalletBatch<'_>) -> Result<(), SpkmError>;

    /// `WithEncryptionKey`: gives the wallet's master key to the callback, and answers what that answers
    /// (`core:src/wallet/wallet.cpp:3594-3598`). Without a master key in memory it gives an empty one.
    fn with_encryption_key(&self, callback: &mut dyn FnMut(&SecretBytes) -> bool) -> bool;

    /// `HasEncryptionKeys`: whether there is a master key record.
    fn has_encryption_keys(&self) -> bool;

    /// `IsLocked`: whether there are encryption keys and no master key in memory.
    fn is_locked(&self) -> bool;

    /// `TopUpCallback`: scripts that the manager watches now (`core:src/wallet/wallet.h`, `CacheNewScriptPubKeys`).
    fn top_up_callback(&self, scripts: &BTreeSet<Script>, manager: DescriptorId);

    /// The chain: `Params()` in Core.
    fn params(&self) -> &'static AddressParams;

    /// Whether a private key may come into the wallet. **In M1 not on `main`** (`spec/10` M1): every function that adds one
    /// asks here, and answers [`SpkmError::PrivateKeysRefused`]. A wallet asks [`private_keys_refused`] earlier, to give the
    /// caller its text before anything is done. A file that holds a key is not opened on such a chain at all (SE-082).
    fn private_keys_allowed(&self) -> bool {
        !private_keys_refused(self.params())
    }

    /// `NotifyCanGetAddressesChanged`. Core sends this signal to those who connected to it, and a wallet connects to its
    /// active managers (`core:src/wallet/wallet.cpp:3613-3623`). Here every manager's is sent.
    fn notify_can_get_addresses_changed(&self, _manager: DescriptorId) {}

    /// `NotifyFirstKeyTimeChanged`. As [`WalletStorage::notify_can_get_addresses_changed`].
    fn notify_first_key_time_changed(&self, _manager: DescriptorId, _birth_time: i64) {}
}

/// Whether private keys are refused on this chain: on `main` until M3 (`spec/06` SE-082, `spec/10` M1). They are not created,
/// imported or loaded; the wallet refuses a file that holds some before it writes to it.
pub fn private_keys_refused(chain: &AddressParams) -> bool {
    *chain == params::MAIN
}

/// `WalletLogPrintf` (`core:src/wallet/scriptpubkeyman.h:146-150`).
pub(crate) fn wallet_log(storage: &dyn WalletStorage, text: &str) {
    storage
        .log()
        .info(format!("[{}] {text}", storage.log_name()));
}
