//! The interface of every key manager: `ScriptPubKeyMan` (`core:src/wallet/scriptpubkeyman.h:72-155`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rbw_descriptor::{FlatSigningProvider, OutputType};
use rbw_keys::bip32::KeyOriginInfo;
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::signature_data::SignatureData;
use rbw_keys::{Destination, OutPoint, Script, SecretBytes, Transaction, TxOut};
use rbw_psbt::{PartiallySignedTransaction, PsbtError};
use rbw_sign::InputError;
use rbw_walletdb::error::DatabaseError;
use rbw_walletdb::records::DescriptorId;
use rbw_walletdb::wallet_batch::WalletBatch;

use crate::redacted_debug;
use crate::signing::{PsbtFillOptions, SigningError};
use crate::storage::WalletStorage;

/// `UNKNOWN_TIME` (`core:src/wallet/scriptpubkeyman.h:61`): the creation time of a manager that has none.
pub const UNKNOWN_TIME: i64 = i64::MAX;

/// `DEFAULT_KEYPOOL_SIZE` (`core:src/wallet/scriptpubkeyman.h:64`).
pub const DEFAULT_KEYPOOL_SIZE: u32 = 1000;

/// Why a manager did not do what it was asked. No text has a key, a script, an address or a descriptor in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpkmError {
    /// `util::Error`: what the caller is told, with the code of its RPC.
    Failed(String),
    /// `std::runtime_error`, with its text. An RPC that does not catch it answers -1 with the text.
    Exception(String),
    /// Where Core stops the process at an assertion. The text is ours.
    Internal(&'static str),
    /// A private key does not come into a wallet on this chain (`spec/10` M1). The text is ours.
    PrivateKeysRefused,
}

impl SpkmError {
    /// The text.
    pub fn message(&self) -> &str {
        match self {
            Self::Failed(text) | Self::Exception(text) => text,
            Self::Internal(text) => text,
            Self::PrivateKeysRefused => {
                "Private keys are not created or imported on the main chain by this version"
            }
        }
    }

    pub(crate) fn failed(text: &str) -> Self {
        Self::Failed(text.to_owned())
    }

    pub(crate) fn exception(text: &str) -> Self {
        Self::Exception(text.to_owned())
    }
}

impl fmt::Display for SpkmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for SpkmError {}

impl From<DatabaseError> for SpkmError {
    /// A batch that cannot be made is an exception in Core (`core:src/wallet/sqlite.cpp:402-416`).
    fn from(error: DatabaseError) -> Self {
        Self::Exception(error.text)
    }
}

/// `WalletDestination` (`core:src/wallet/scriptpubkeyman.h:66-70`).
#[derive(Clone, PartialEq, Eq)]
pub struct WalletDestination {
    /// The address. `Destination::None` for a script that has none, as Core's `CNoDestination`.
    pub destination: Destination,
    /// Whether it is for change, when the manager knows. A descriptor manager does not.
    pub internal: Option<bool>,
}

/// `CKeyMetadata` (`core:src/wallet/walletdb.h:136-182`) as far as a descriptor manager fills it in: it always has an origin,
/// never a seed or a key path.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyMetadata {
    /// `nCreateTime`: the descriptor's.
    pub create_time: i64,
    /// `key_origin`.
    pub key_origin: KeyOriginInfo,
}

redacted_debug! {
    WalletDestination => "WalletDestination",
    KeyMetadata => "KeyMetadata",
}

/// A manager of some of a wallet's scripts: `ScriptPubKeyMan` (`core:src/wallet/scriptpubkeyman.h:79-155`). A function that is
/// not written answers what Core's base class does.
///
/// [`WalletStorage`] says who holds which lock.
pub trait ScriptPubKeyMan: Send + Sync {
    /// `GetNewDestination`: the next address. The caller tops up before.
    fn get_new_destination(
        &self,
        _storage: &dyn WalletStorage,
        _output_type: OutputType,
    ) -> Result<Destination, SpkmError> {
        Err(SpkmError::failed("Not supported"))
    }

    /// `IsMine`.
    fn is_mine(&self, _script: &Script) -> bool {
        false
    }

    /// `CheckDecryptionKey`: whether the key decrypts all keys of the manager. An error is Core's exception.
    fn check_decryption_key(
        &self,
        _storage: &dyn WalletStorage,
        _master_key: &SecretBytes,
    ) -> Result<bool, SpkmError> {
        Ok(false)
    }

    /// `Encrypt`: encrypts the manager's keys, in memory and in the batch's transaction. When it answers false the wallet
    /// aborts the transaction; Core stops the process.
    fn encrypt(&self, _master_key: &SecretBytes, _batch: &mut WalletBatch<'_>) -> bool {
        false
    }

    /// `GetReservedDestination`: the next address and its index.
    fn get_reserved_destination(
        &self,
        _storage: &dyn WalletStorage,
        _output_type: OutputType,
        _internal: bool,
    ) -> Result<(Destination, i64), SpkmError> {
        Err(SpkmError::failed("Not supported"))
    }

    /// `KeepDestination`. A descriptor manager has nothing to do here.
    fn keep_destination(&self, _index: i64, _output_type: OutputType) {}

    /// `ReturnDestination`. An error is the exception of a batch that cannot be made.
    fn return_destination(
        &self,
        _storage: &dyn WalletStorage,
        _index: i64,
        _internal: bool,
        _destination: &Destination,
    ) -> Result<(), SpkmError> {
        Ok(())
    }

    /// `TopUp`: makes scripts ahead, `size` of them or with 0 as many as `-keypool` says. False when it cannot, as when a
    /// hardened step is needed and the wallet is locked.
    fn top_up(&self, _storage: &dyn WalletStorage, _size: u32) -> Result<bool, SpkmError> {
        Ok(false)
    }

    /// `MarkUnusedAddresses`: marks everything up to the script as used, and answers what that was.
    fn mark_unused_addresses(
        &self,
        _storage: &dyn WalletStorage,
        _script: &Script,
    ) -> Result<Vec<WalletDestination>, SpkmError> {
        Ok(Vec::new())
    }

    /// `IsHDEnabled`.
    fn is_hd_enabled(&self) -> bool {
        false
    }

    /// `CanGetAddresses`: whether there are addresses to give out, or can be.
    fn can_get_addresses(&self, _internal: bool) -> bool {
        false
    }

    /// `HavePrivateKeys`.
    fn have_private_keys(&self) -> bool {
        false
    }

    /// `HaveCryptedKeys`.
    fn have_crypted_keys(&self) -> bool {
        false
    }

    /// `GetKeyPoolSize`.
    fn get_key_pool_size(&self) -> u32 {
        0
    }

    /// `GetTimeFirstKey`.
    fn get_time_first_key(&self) -> i64 {
        0
    }

    /// `GetMetadata`.
    fn get_metadata(&self, _destination: &Destination) -> Option<KeyMetadata> {
        None
    }

    /// `GetSolvingProvider`: what is needed to solve a script, without private keys.
    fn get_solving_provider(&self, _script: &Script) -> Option<FlatSigningProvider> {
        None
    }

    /// `CanProvide`: whether there is a solving provider for the script.
    fn can_provide(&self, _script: &Script, _data: &mut SignatureData) -> bool {
        false
    }

    /// `SignTransaction`: signs what the manager has keys for. Whether all inputs are signed. `errors` is by the index of the
    /// input; one that is fine is taken out of it, so that several managers can be asked one after the other. Outputs that
    /// are not known are not among the `coins`, or are null.
    fn sign_transaction(
        &self,
        _storage: &dyn WalletStorage,
        _transaction: &mut Transaction,
        _coins: &BTreeMap<OutPoint, TxOut>,
        _sighash_type: i32,
        _errors: &mut BTreeMap<usize, InputError>,
    ) -> bool {
        false
    }

    /// `SignMessage`: the signature in base64, with the key of a P2PKH address.
    fn sign_message(
        &self,
        _storage: &dyn WalletStorage,
        _message: &[u8],
        _pub_key_hash: &[u8; 20],
    ) -> Result<String, SigningError> {
        Err(SigningError::SigningFailed)
    }

    /// `FillPSBT`: puts in what is known and, when asked to, signs. The answer is how many inputs are signed, or could be.
    fn fill_psbt(
        &self,
        _storage: &dyn WalletStorage,
        _psbt: &mut PartiallySignedTransaction,
        _data: &PrecomputedTransactionData,
        _options: &PsbtFillOptions,
    ) -> Result<usize, PsbtError> {
        Err(PsbtError::Unsupported)
    }

    /// `GetID`.
    fn get_id(&self) -> DescriptorId;

    /// `GetScriptPubKeys`: every script the manager watches.
    fn get_script_pub_keys(&self) -> BTreeSet<Script> {
        BTreeSet::new()
    }
}
