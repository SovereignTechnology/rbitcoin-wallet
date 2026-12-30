//! Loading a wallet: `WalletBatch::LoadWallet` (`core:src/wallet/walletdb.cpp:1134-1226`, `spec/05` section 7), and the writes Core makes
//! after it.
//!
//! The order, the results and the log lines are Core's; the highest result wins. On top of it come the rules of
//! `spec/05` that are stricter (its section 10.3): a record with bytes left over, a private key of another public key, a transaction
//! under another's key, an unknown address type, and encryption that does not fit together, each `CORRUPT` with a log
//! line of ours.
//!
//! Core's `LoadWallet` writes. Here nothing is written: [`write_version`], [`reorder_transactions`],
//! [`remove_extraneous_master_keys`] and [`abandon_coinbases`] are what it does, for the caller to run. The upgrade of the
//! last-hardened cache (W6 of `spec/05` section 7.3) needs private keys and is the engine's.

use std::collections::{BTreeMap, BTreeSet};

use rbw_keys::SecretBytes;
use rbw_keys::bip32::ExtPubKey;
use rbw_keys::key::Key;
use rbw_keys::pubkey::PubKey;
use rbw_keys::serialize::{DeserializeError, Reader};
use rbw_keys::transaction::{OutPoint, Transaction, Txid, Wtxid};

use crate::codec::{DecodeError, end, key_of, read_i32, read_slice, read_u64, whole};
use crate::error::DbErrors;
use crate::flags::WalletFlags;
use crate::log::Log;
use crate::records::{
    DescriptorId, DescriptorKey, Locator, MasterKey, OutputType, Purpose, RecordType, TX_KEY,
    UNKNOWN_FLAGS, UNKNOWN_OUTPUT_TYPE, VARIANT_TXID, VARIANT_WTXID, WalletDescriptor, check_pair,
    decode_string, decode_xpub, key_pair_hash, read_cache_key, read_out_point, variant_prefix,
};
use crate::sqlite::{BatchError, ScanError};
use crate::wallet_batch::WalletBatch;
use crate::wallet_tx::{BlockHash, TxState, WalletTx};

/// `CLIENT_VERSION` of the release whose files these are (`spec/05` WF-122).
pub const CLIENT_VERSION: i32 = 320_100;

/// What a load is told.
#[derive(Debug, Clone)]
pub struct LoadOptions {
    /// `GetName()`, for the texts that have it.
    pub wallet_name: String,
    /// External signers are supported.
    pub external_signer: bool,
}

/// Why a descriptor's text is refused: `FromStream` (`core:src/wallet/walletutil.h:113-131`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptorError {
    /// The parser's text.
    Invalid(String),
    /// It is more than one descriptor.
    Multipath,
}

/// What the engine does with a descriptor during a load. The parser is not this crate's. It is asked for an audit too, about the
/// copy of a wallet (`crate::rails`), so nothing may come of an answer.
pub trait DescriptorCheck {
    /// `Parse` with a required checksum. The answer is `IsRange()`.
    fn parse(&self, descriptor: &[u8]) -> Result<bool, DescriptorError>;

    /// `LoadDescriptorScriptPubKeyMan` (`core:src/wallet/scriptpubkeyman.cpp:849-861`, `:1495-1526`): every index of the range expands from
    /// the cache (WF-057), and no script is there twice. The error is the text of Core's exception. The identifier is the
    /// file's; whether it is the descriptor's hash is at most worth a warning (WF-053).
    fn load(&self, id: &DescriptorId, descriptor: &LoadedDescriptor) -> Result<(), String>;

    /// How many positions the descriptors of the file may name together (WF-184). All of them are counted before the
    /// first one is loaded. `None` is no limit, as in Core.
    fn most_positions(&self) -> Option<u64> {
        None
    }
}

/// A descriptor with all its records.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedDescriptor {
    /// The record. The range is `[0, 1)` when the descriptor is not ranged, whatever the file says (WF-055).
    pub value: WalletDescriptor,
    /// The caches.
    pub cache: DescriptorCache,
    /// The private keys.
    pub keys: BTreeMap<PubKey, Key>,
    /// The encrypted private keys.
    pub crypted_keys: BTreeMap<PubKey, SecretBytes>,
}

/// `DescriptorCache`.
#[derive(Clone, PartialEq, Default)]
pub struct DescriptorCache {
    /// The parents' keys, by the position of the key expression.
    pub parents: BTreeMap<u32, ExtPubKey>,
    /// Derived keys, by position and then by index.
    pub derived: BTreeMap<u32, BTreeMap<u32, ExtPubKey>>,
    /// The keys of the last hardened step, by position.
    pub last_hardened: BTreeMap<u32, ExtPubKey>,
}

impl std::fmt::Debug for DescriptorCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DescriptorCache(<redacted>)")
    }
}

/// A `destdata` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestData {
    /// `used`: the address was spent from.
    PreviouslySpent,
    /// `rr` and a number: a receive request.
    ReceiveRequest {
        /// What follows `rr`.
        id: SecretBytes,
        /// The bytes of a [`crate::records::ReceiveRequest`]. Core does not look at them.
        request: SecretBytes,
    },
    /// Anything else. Core reads it and forgets it.
    Other {
        /// The key.
        key: SecretBytes,
        /// The value.
        value: SecretBytes,
    },
}

/// The address book's records, each list in the file's order. Two texts can be the same address: the later one counts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AddressBook {
    /// An address and its label.
    pub names: Vec<(SecretBytes, SecretBytes)>,
    /// An address and its purpose, `None` for one Core does not know.
    pub purposes: Vec<(SecretBytes, Option<Purpose>)>,
    /// An address and one datum.
    pub dest_data: Vec<(SecretBytes, DestData)>,
}

/// Everything a wallet file holds.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedWallet {
    /// `LOAD_OK`, or `NONCRITICAL_ERROR`: then Core writes nothing after the load.
    pub result: DbErrors,
    /// The `version` record: the last client that wrote it.
    pub last_client: Option<i32>,
    /// The flags.
    pub flags: WalletFlags,
    /// The descriptors.
    pub descriptors: BTreeMap<DescriptorId, LoadedDescriptor>,
    /// The address book.
    pub address_book: AddressBook,
    /// The active descriptors, by address type and whether they are for change.
    pub active: BTreeMap<(OutputType, bool), DescriptorId>,
    /// The master keys.
    pub master_keys: BTreeMap<u32, MasterKey>,
    /// The transactions.
    pub txs: BTreeMap<Txid, WalletTx>,
    /// The outputs that stay locked.
    pub locked: BTreeSet<OutPoint>,
    /// The next position in the list of transactions.
    pub order_pos_next: i64,
    /// `ReadBestBlock`.
    pub best_block: Option<Locator>,
}

impl LoadedWallet {
    /// Whether any descriptor has an encrypted key (`HaveCryptedKeys`).
    pub fn have_crypted_keys(&self) -> bool {
        self.descriptors
            .values()
            .any(|d| !d.crypted_keys.is_empty())
    }

    /// Whether any descriptor has a private key that is not encrypted.
    pub fn have_plain_keys(&self) -> bool {
        self.descriptors.values().any(|d| !d.keys.is_empty())
    }

    /// Whether any descriptor has a private key, encrypted or not.
    pub fn have_private_keys(&self) -> bool {
        self.have_plain_keys() || self.have_crypted_keys()
    }

    /// Whether a transaction has no position, so that [`reorder_transactions`] is due.
    pub fn any_unordered(&self) -> bool {
        self.txs.values().any(|tx| tx.order_pos == -1)
    }
}

/// How one record failed.
enum Failure {
    /// The walk goes on. The text is logged.
    Record(DbErrors, String),
    /// The same with a text that can hold record data, because Core's does.
    Private(DbErrors, String),
    /// An exception nothing catches: the text is logged and the load is over.
    Uncaught(String),
}

/// The end of a load: what is logged.
struct Uncaught(String);

impl From<DeserializeError> for Failure {
    fn from(error: DeserializeError) -> Self {
        Self::from(DecodeError::from(error))
    }
}

impl From<DecodeError> for Failure {
    fn from(error: DecodeError) -> Self {
        match error {
            DecodeError::Stream(_) => Self::Uncaught(error.to_string()),
            DecodeError::Trailing | DecodeError::Rule(_) => corrupt(&error.to_string()),
        }
    }
}

fn corrupt(text: &str) -> Failure {
    Failure::Record(DbErrors::Corrupt, text.to_owned())
}

/// A walk over one type's records.
struct Walk {
    result: DbErrors,
    records: u32,
}

/// `LoadWallet` without what it writes. An error is a result that does not load; everything that led to it is logged.
///
/// Of the log lines two hold record data, as in Core, and are marked private: the purpose of an address that is not
/// one of Core's three, with the address, and what the parser said about a descriptor. A third has the identifier of
/// an active descriptor.
pub fn load_wallet(
    batch: &WalletBatch<'_>,
    options: &LoadOptions,
    check: &dyn DescriptorCheck,
    log: &Log,
) -> Result<LoadedWallet, DbErrors> {
    Loader {
        batch,
        options,
        check,
        log,
    }
    .load()
}

struct Loader<'a, 'b> {
    batch: &'a WalletBatch<'b>,
    options: &'a LoadOptions,
    check: &'a dyn DescriptorCheck,
    log: &'a Log,
}

impl Loader<'_, '_> {
    fn load(&self) -> Result<LoadedWallet, DbErrors> {
        let last_client = self.read_single(RecordType::Version, read_i32)?;
        if let Some(version) = last_client {
            self.log.info(format!("Last client version = {version}"));
        }
        let Some(bits) = self.read_single(RecordType::Flags, read_u64)? else {
            // Core goes on and stops the process at an assertion. WF-121: refused.
            return Err(self.refuse("Error reading wallet database: No wallet flags found"));
        };
        let Ok(flags) = WalletFlags::load(bits) else {
            self.log.info(UNKNOWN_FLAGS);
            return Err(DbErrors::TooNew);
        };
        if !flags.has(WalletFlags::DESCRIPTORS) {
            return Err(DbErrors::LegacyWallet);
        }
        if flags.has(WalletFlags::EXTERNAL_SIGNER) && !self.options.external_signer {
            self.log.info("Error: External signer wallet being loaded without external signer support compiled");
            return Err(DbErrors::ExternalSignerSupportRequired);
        }
        let mut wallet = LoadedWallet {
            result: DbErrors::LoadOk,
            last_client,
            flags,
            descriptors: BTreeMap::new(),
            address_book: AddressBook::default(),
            active: BTreeMap::new(),
            master_keys: BTreeMap::new(),
            txs: BTreeMap::new(),
            locked: BTreeSet::new(),
            order_pos_next: 0,
            best_block: None,
        };
        let result = match self.load_records(&mut wallet) {
            Ok(result) => result,
            Err(Uncaught(text)) => return Err(self.refuse(text)),
        };
        if !result.is_loadable() {
            return Err(result);
        }
        wallet.result = result;
        self.check_encryption(&wallet)?;
        let old = self.read_single(RecordType::BestBlock, read_locator)?;
        wallet.best_block = match old {
            Some(locator) if !locator.0.is_empty() => Some(locator),
            _ => self.read_single(RecordType::BestBlockNoMerkle, read_locator)?,
        };
        Ok(wallet)
    }

    fn refuse(&self, text: impl Into<String>) -> DbErrors {
        self.log.info(text);
        DbErrors::Corrupt
    }

    fn load_records(&self, wallet: &mut LoadedWallet) -> Result<DbErrors, Uncaught> {
        let mut result = self.legacy()?;
        let counted = self.count_positions()?;
        if counted != DbErrors::LoadOk {
            return Ok(result.max(counted));
        }
        result = result.max(self.descriptors(wallet)?);
        // Later records may name a descriptor that was not understood, which would look like corruption.
        if result == DbErrors::UnknownDescriptor {
            return Ok(result);
        }
        result = result.max(self.address_book(&mut wallet.address_book)?);
        result = result.max(self.active(wallet)?);
        result = result.max(self.master_keys(wallet)?);
        result = result.max(self.transactions(wallet)?);
        Ok(result)
    }

    /// `DatabaseBatch::Read` (`core:src/wallet/db.h`) of a record whose key is its type alone. A value that is too short is as none,
    /// as in Core; one that is too long is refused.
    fn read_single<T>(
        &self,
        record_type: RecordType,
        read: impl FnOnce(&mut Reader<'_>) -> Result<T, DeserializeError>,
    ) -> Result<Option<T>, DbErrors> {
        match self.batch.read_at(record_type) {
            Ok(None) => Ok(None),
            Ok(Some(value)) => match whole(value.expose(), read) {
                Ok(value) => Ok(Some(value)),
                Err(DecodeError::Stream(_)) => Ok(None),
                Err(error) => Err(self.refuse(error.to_string())),
            },
            // Core takes this for no record too. A file that cannot be read is not one without flags.
            Err(error) => Err(self.refuse(format!(
                "Error reading '{}' record: {error}",
                record_type.name()
            ))),
        }
    }

    /// `LoadRecords` (`core:src/wallet/walletdb.cpp:472-505`).
    fn walk(
        &self,
        record_type: RecordType,
        prefix: &[u8],
        mut each: impl FnMut(&mut Reader<'_>, &[u8]) -> Result<(), Failure>,
    ) -> Result<Walk, Uncaught> {
        let mut walk = Walk {
            result: DbErrors::LoadOk,
            records: 0,
        };
        let name = record_type.name();
        let done = self
            .batch
            .batch()
            .for_each_in_prefix_range(prefix, |key, value| {
                let mut key = Reader::new(key);
                let found =
                    read_slice(&mut key).map_err(|e| Uncaught(DecodeError::from(e).to_string()))?;
                if found != name.as_bytes() {
                    return Err(Uncaught(format!(
                        "A record is among the '{name}' ones and is not one"
                    )));
                }
                match each(&mut key, value) {
                    Ok(()) => {}
                    Err(Failure::Record(result, text)) => {
                        self.log.info(text);
                        walk.result = walk.result.max(result);
                    }
                    Err(Failure::Private(result, text)) => {
                        self.log.private(text);
                        walk.result = walk.result.max(result);
                    }
                    Err(Failure::Uncaught(text)) => return Err(Uncaught(text)),
                }
                walk.records = walk.records.saturating_add(1);
                Ok(())
            });
        match done {
            Ok(()) => {}
            Err(ScanError::Stopped(uncaught)) => return Err(uncaught),
            Err(ScanError::Cursor(error)) => return Err(Uncaught(error.text)),
            Err(ScanError::Step(BatchError::NotOpen)) => {
                self.log.info(format!(
                    "Error getting database cursor for '{name}' records"
                ));
                walk.result = DbErrors::Corrupt;
            }
            Err(ScanError::Step(_)) => {
                self.log.info(format!(
                    "Error reading next '{name}' record for wallet database"
                ));
                walk.result = DbErrors::Corrupt;
            }
        }
        Ok(walk)
    }

    /// `LoadLegacyWalletRecords` of a descriptor wallet, and `HasLegacyRecords` (`core:src/wallet/walletdb.cpp:521-557`).
    fn legacy(&self) -> Result<DbErrors, Uncaught> {
        for record_type in RecordType::LEGACY {
            let walk = self
                .batch
                .batch()
                .for_each_in_prefix_range(&record_type.prefix(), |_, _| Err(()));
            match walk {
                Ok(()) => {}
                Err(ScanError::Cursor(error)) => return Err(Uncaught(error.text)),
                Err(ScanError::Step(BatchError::NotOpen)) => {
                    return Err(Uncaught(format!(
                        "Error getting database cursor for '{}' records",
                        record_type.name()
                    )));
                }
                Err(ScanError::Stopped(()) | ScanError::Step(_)) => {
                    self.log.info(format!(
                        "Error: Unexpected legacy entry found in descriptor wallet {}. The wallet might have been tampered with or created with malicious intent.",
                        self.options.wallet_name
                    ));
                    return Ok(DbErrors::UnexpectedLegacyEntry);
                }
            }
        }
        Ok(DbErrors::LoadOk)
    }

    fn unknown_descriptor(&self, last_client: Option<i32>, details: &str) -> Failure {
        let why = if last_client.unwrap_or(CLIENT_VERSION) > CLIENT_VERSION {
            "The wallet might have been created on a newer version. "
        } else {
            "The database might be corrupted or the software version is not compatible with one of your wallet descriptors. "
        };
        Failure::Private(
            DbErrors::UnknownDescriptor,
            format!(
                "Error: Unrecognized descriptor found in wallet {}. {why}Please try running the latest software version\nDetails: {details}",
                self.options.wallet_name
            ),
        )
    }

    /// `WalletDescriptor::FromStream` (`core:src/wallet/walletutil.h:113-131`). The flag is whether bytes are left over.
    fn parse_descriptor(&self, value: &[u8]) -> Result<(WalletDescriptor, bool), String> {
        let mut reader = Reader::new(value);
        let record = WalletDescriptor::read(&mut reader)
            .map_err(|error| DecodeError::from(error).to_string())?;
        match self.check.parse(record.descriptor.expose()) {
            Ok(is_range) => Ok((record.with_range(is_range), !reader.is_empty())),
            Err(DescriptorError::Invalid(text)) => {
                Err(format!("Invalid descriptor: {text}: iostream error"))
            }
            Err(DescriptorError::Multipath) => {
                Err("Can't load a multipath descriptor from databases: iostream error".to_owned())
            }
        }
    }

    /// Refuses a file whose descriptors name more positions together than there may be (WF-184). It looks at all of
    /// them before one is loaded: a load derives the scripts of each position and keeps them.
    fn count_positions(&self) -> Result<DbErrors, Uncaught> {
        let Some(most) = self.check.most_positions() else {
            return Ok(DbErrors::LoadOk);
        };
        let mut positions: u64 = 0;
        let walk = self.walk(
            RecordType::WalletDescriptor,
            &RecordType::WalletDescriptor.prefix(),
            |_, value| {
                // What is no descriptor is refused when it is its turn, and nothing is derived from it.
                let Ok((descriptor, _)) = self.parse_descriptor(value) else {
                    return Ok(());
                };
                // Wherever the range starts: the next top-up goes from the number of the positions that were loaded to
                // the end of the range, and at least to the next one that is given out
                // (`core:src/wallet/scriptpubkeyman.cpp:1119-1132`).
                let end = descriptor.range_end.max(descriptor.next_index);
                // There is no position below zero: the first one ends the load.
                positions = positions.saturating_add(u64::try_from(end).unwrap_or(0));
                Ok(())
            },
        )?;
        if positions > most {
            return Ok(self.refuse(format!(
                "Error: The descriptors of this wallet have more than {most} addresses"
            )));
        }
        Ok(walk.result)
    }

    /// `LoadDescriptorWalletRecords` (`core:src/wallet/walletdb.cpp:759-915`).
    fn descriptors(&self, wallet: &mut LoadedWallet) -> Result<DbErrors, Uncaught> {
        // Core sets these for each descriptor, so its line has the numbers of the last one.
        let (mut plain, mut encrypted) = (0, 0);
        let last_client = wallet.last_client;
        let walk = self.walk(
            RecordType::WalletDescriptor,
            &RecordType::WalletDescriptor.prefix(),
            |key, value| {
                let id = read_id(key)?;
                let (value, trailing) = self
                    .parse_descriptor(value)
                    .map_err(|details| self.unknown_descriptor(last_client, &details))?;
                end(key)?;
                if trailing {
                    return Err(DecodeError::Trailing.into());
                }
                let mut descriptor = LoadedDescriptor {
                    value,
                    cache: DescriptorCache::default(),
                    keys: BTreeMap::new(),
                    crypted_keys: BTreeMap::new(),
                };
                let mut result = self.cache(&id, &mut descriptor.cache)?;
                let keys = self.keys(&id, &mut descriptor.keys)?;
                result = result.max(keys.result);
                plain = keys.records;
                let crypted_keys = self.crypted_keys(&id, &mut descriptor.crypted_keys)?;
                result = result.max(crypted_keys.result);
                encrypted = crypted_keys.records;

                // By the records there are, as Core has read both kinds when it looks
                // (`core:src/wallet/walletdb.cpp:887-913`): a record that WF-040 refused still counts.
                if plain > 0 && encrypted > 0 {
                    return Err(corrupt(
                        "Wallet contains both unencrypted and encrypted keys",
                    ));
                }
                self.check
                    .load(&id, &descriptor)
                    .map_err(|text| corrupt(&text))?;
                if result != DbErrors::LoadOk {
                    return Err(Failure::Record(result, String::new()));
                }
                wallet.descriptors.insert(id, descriptor);
                Ok(())
            },
        )?;
        if walk.result <= DbErrors::NonCriticalError {
            self.log.info(format!(
                "Descriptors: {}, Descriptor Keys: {plain} plaintext, {encrypted} encrypted, {} total.",
                walk.records,
                plain.saturating_add(encrypted)
            ));
        }
        Ok(walk.result)
    }

    fn cache(&self, id: &DescriptorId, cache: &mut DescriptorCache) -> Result<DbErrors, Failure> {
        let record_type = RecordType::WalletDescriptorCache;
        let keys = self.walk(
            record_type,
            &key_of(record_type.name(), &[&id.0]),
            |key, value| {
                let (of, position, index) = read_cache_key(key)?;
                same_id(&of, id)?;
                let xpub = decode_xpub(value)?;
                end(key)?;
                match index {
                    None => cache.parents.insert(position, xpub),
                    Some(index) => cache
                        .derived
                        .entry(position)
                        .or_default()
                        .insert(index, xpub),
                };
                Ok(())
            },
        )?;
        let record_type = RecordType::WalletDescriptorLhCache;
        let last_hardened = self.walk(
            record_type,
            &key_of(record_type.name(), &[&id.0]),
            |key, value| {
                same_id(&read_id(key)?, id)?;
                let position = key.u32()?;
                let xpub = decode_xpub(value)?;
                end(key)?;
                cache.last_hardened.insert(position, xpub);
                Ok(())
            },
        )?;
        Ok(keys.result.max(last_hardened.result))
    }

    fn keys(&self, id: &DescriptorId, keys: &mut BTreeMap<PubKey, Key>) -> Result<Walk, Failure> {
        let record_type = RecordType::WalletDescriptorKey;
        let walk = self.walk(
            record_type,
            &key_of(record_type.name(), &[&id.0]),
            |key, value| {
                same_id(&read_id(key)?, id)?;
                let pub_key = PubKey::unserialize(key)?;
                if !pub_key.is_valid() {
                    return Err(corrupt(
                        "Error reading wallet database: descriptor unencrypted key CPubKey corrupt",
                    ));
                }
                let mut reader = Reader::new(value);
                let record = DescriptorKey::read(&mut reader)?;
                if key_pair_hash(&pub_key, record.der.expose()) != record.hash {
                    return Err(corrupt(
                        "Error reading wallet database: descriptor unencrypted key CPubKey/CPrivKey corrupt",
                    ));
                }
                let private = Key::load_unchecked(record.der.expose(), &pub_key).ok_or_else(|| {
                    corrupt(
                        "Error reading wallet database: descriptor unencrypted key CPrivKey corrupt",
                    )
                })?;
                check_pair(&private, &pub_key)?;
                end(&reader)?;
                end(key)?;
                keys.insert(pub_key, private);
                Ok(())
            },
        )?;
        Ok(walk)
    }

    fn crypted_keys(
        &self,
        id: &DescriptorId,
        keys: &mut BTreeMap<PubKey, SecretBytes>,
    ) -> Result<Walk, Failure> {
        let record_type = RecordType::WalletDescriptorCryptedKey;
        let walk = self.walk(
            record_type,
            &key_of(record_type.name(), &[&id.0]),
            |key, value| {
                same_id(&read_id(key)?, id)?;
                let pub_key = PubKey::unserialize(key)?;
                if !pub_key.is_valid() {
                    return Err(corrupt(
                        "Error reading wallet database: descriptor encrypted key CPubKey corrupt",
                    ));
                }
                let secret = decode_string(value)?;
                end(key)?;
                keys.insert(pub_key, secret);
                Ok(())
            },
        )?;
        Ok(walk)
    }

    /// `LoadAddressBookRecords` (`core:src/wallet/walletdb.cpp:917-980`).
    fn address_book(&self, book: &mut AddressBook) -> Result<DbErrors, Uncaught> {
        let names = self.walk(
            RecordType::Name,
            &RecordType::Name.prefix(),
            |key, value| {
                let address = read_secret(key)?;
                let label = decode_string(value)?;
                end(key)?;
                book.names.push((address, label));
                Ok(())
            },
        )?;
        let purposes = self.walk(
            RecordType::Purpose,
            &RecordType::Purpose.prefix(),
            |key, value| {
                let address = read_secret(key)?;
                let text = decode_string(value)?;
                end(key)?;
                let purpose = Purpose::from_text(text.expose());
                if purpose.is_none() {
                    self.log.private(format!(
                        "Warning: nonstandard purpose string '{}' for address '{}'",
                        String::from_utf8_lossy(text.expose()),
                        String::from_utf8_lossy(address.expose())
                    ));
                }
                book.purposes.push((address, purpose));
                Ok(())
            },
        )?;
        let dest_data = self.walk(
            RecordType::DestData,
            &RecordType::DestData.prefix(),
            |key, value| {
                let address = read_secret(key)?;
                let name = read_secret(key)?;
                let value = decode_string(value)?;
                end(key)?;
                let datum = match name.expose() {
                    b"used" => DestData::PreviouslySpent,
                    [b'r', b'r', id @ ..] => DestData::ReceiveRequest {
                        id: SecretBytes::new(id.to_vec()),
                        request: value,
                    },
                    _ => DestData::Other { key: name, value },
                };
                book.dest_data.push((address, datum));
                Ok(())
            },
        )?;
        Ok(names.result.max(purposes.result).max(dest_data.result))
    }

    /// `LoadActiveSPKMs` (`core:src/wallet/walletdb.cpp:1087-1115`) and `LoadActiveScriptPubKeyMan` (`core:src/wallet/wallet.cpp:3752-3771`).
    fn active(&self, wallet: &mut LoadedWallet) -> Result<DbErrors, Uncaught> {
        let mut result = DbErrors::LoadOk;
        let mut seen = BTreeSet::new();
        for (record_type, internal) in [
            (RecordType::ActiveExternalSpk, false),
            (RecordType::ActiveInternalSpk, true),
        ] {
            let walk = self.walk(record_type, &record_type.prefix(), |key, value| {
                let byte = key.u8()?;
                let mut reader = Reader::new(value);
                let id = read_id(&mut reader)?;
                if !seen.insert((byte, internal)) {
                    return Err(corrupt(
                        "Multiple ScriptpubKeyMans specified for a single type",
                    ));
                }
                let output_type =
                    OutputType::from_byte(byte).ok_or(DecodeError::Rule(UNKNOWN_OUTPUT_TYPE))?;
                end(&reader)?;
                end(key)?;
                self.log.private(format!(
                    "Setting spkMan to active: id = {id}, type = {}, internal = {internal}",
                    output_type.text()
                ));
                if !wallet.descriptors.contains_key(&id) {
                    return Err(corrupt("An active descriptor is not in the wallet"));
                }
                wallet.active.insert((output_type, internal), id);
                // One that is active for both is active for the last.
                if wallet.active.get(&(output_type, !internal)) == Some(&id) {
                    wallet.active.remove(&(output_type, !internal));
                }
                Ok(())
            })?;
            result = result.max(walk.result);
        }
        Ok(result)
    }

    /// `LoadDecryptionKeys` (`core:src/wallet/walletdb.cpp:1117-1132`) and `LoadEncryptionKey` (`:404-428`).
    fn master_keys(&self, wallet: &mut LoadedWallet) -> Result<DbErrors, Uncaught> {
        let record_type = RecordType::MasterKey;
        let walk = self.walk(record_type, &record_type.prefix(), |key, value| {
            let stream = |e: DeserializeError| corrupt(&DecodeError::from(e).to_string());
            let id = key.u32().map_err(stream)?;
            let mut reader = Reader::new(value);
            let record = MasterKey::read(&mut reader).map_err(stream)?;
            if wallet.master_keys.contains_key(&id) {
                return Err(corrupt(&format!(
                    "Error reading wallet database: duplicate CMasterKey id {id}"
                )));
            }
            end(&reader)?;
            end(key)?;
            if record.derivation_method != 0 {
                return Err(corrupt("A master key has an unknown derivation method"));
            }
            wallet.master_keys.insert(id, record);
            Ok(())
        })?;
        Ok(walk.result)
    }

    /// `ReadWtxVariants` (`core:src/wallet/walletdb.cpp:982-1015`), and that the key is the transaction's, at which Core does not look.
    fn variants(&self, txid: &Txid) -> Result<BTreeMap<Wtxid, Transaction>, String> {
        let mut variants = BTreeMap::new();
        let name = RecordType::WtxVariant.name();
        let walk =
            self.batch
                .batch()
                .for_each_in_prefix_range(&variant_prefix(txid), |key, value| {
                    let mut reader = Reader::new(value);
                    let tx = Transaction::unserialize(&mut reader, true)
                        .map_err(|e| DecodeError::from(e).to_string())?;
                    if tx.txid() != *txid {
                        return Err(VARIANT_TXID.to_owned());
                    }
                    let wtxid = tx.wtxid();
                    if variants.contains_key(&wtxid) {
                        return Err("Duplicate witness variant".to_owned());
                    }
                    if key != crate::records::variant_key(txid, &wtxid) {
                        return Err(VARIANT_WTXID.to_owned());
                    }
                    end(&reader).map_err(|e| e.to_string())?;
                    variants.insert(wtxid, tx);
                    Ok(())
                });
        match walk {
            Ok(()) => Ok(variants),
            Err(ScanError::Stopped(text)) => Err(text),
            Err(ScanError::Cursor(error)) => Err(error.text),
            Err(ScanError::Step(BatchError::NotOpen)) => Err(format!(
                "Error getting database cursor for '{name}' records"
            )),
            Err(ScanError::Step(_)) => Err(format!("Error reading '{name}' record")),
        }
    }

    /// `LoadTxRecords` (`core:src/wallet/walletdb.cpp:1017-1085`), without the abandoned coinbases.
    fn transactions(&self, wallet: &mut LoadedWallet) -> Result<DbErrors, Uncaught> {
        let txs = self.walk(RecordType::Tx, &RecordType::Tx.prefix(), |key, value| {
            let bad = |text: &str| corrupt(&format!("Error: Corrupt tx record found: {text}"));
            let txid = Txid(key.array()?);
            let variants = self.variants(&txid).map_err(|text| bad(&text))?;
            let mut tx = WalletTx::decode(value).map_err(|e| bad(&e.to_string()))?;
            for variant in variants.into_values() {
                tx.add_variant(variant)
                    .map_err(|_| bad("variant txid does not match wallet txid"))?;
            }
            end(key)?;
            if wallet.txs.contains_key(&tx.txid()) {
                return Err(corrupt(
                    "Error: Corrupt transaction found. This can be fixed by removing transactions from wallet and rescanning.",
                ));
            }
            // Core loads it and rescans (WF-063).
            if tx.txid() != txid {
                return Err(bad(TX_KEY));
            }
            wallet.txs.insert(txid, tx);
            Ok(())
        })?;
        let locked = self.walk(
            RecordType::LockedUtxo,
            &RecordType::LockedUtxo.prefix(),
            |key, _| {
                let point = read_out_point(key)?;
                end(key)?;
                wallet.locked.insert(point);
                Ok(())
            },
        )?;
        let next = self.walk(
            RecordType::OrderPosNext,
            &RecordType::OrderPosNext.prefix(),
            |key, value| {
                let mut reader = Reader::new(value);
                wallet.order_pos_next = reader.i64().map_err(|e| {
                    Failure::Record(DbErrors::NonCriticalError, DecodeError::from(e).to_string())
                })?;
                end(&reader)?;
                end(key)?;
                Ok(())
            },
        )?;
        Ok(txs.result.max(locked.result).max(next.result))
    }

    /// WF-101: what would never unlock, or is half encrypted. Within one descriptor Core looks itself.
    fn check_encryption(&self, wallet: &LoadedWallet) -> Result<(), DbErrors> {
        if wallet.have_crypted_keys() && wallet.master_keys.is_empty() {
            return Err(self.refuse("The wallet has encrypted keys and no master key"));
        }
        // A wallet without private keys that has a master key is what Core cleans up (W7). Plain keys in it are ignored
        // by neither program, and the same rule holds for them.
        let cleaned_up =
            wallet.flags.has(WalletFlags::DISABLE_PRIVATE_KEYS) && !wallet.have_crypted_keys();
        if !wallet.master_keys.is_empty() && wallet.have_plain_keys() && !cleaned_up {
            return Err(self.refuse("The wallet has a master key and keys that are not encrypted"));
        }
        Ok(())
    }
}

impl From<Uncaught> for Failure {
    fn from(uncaught: Uncaught) -> Self {
        Self::Uncaught(uncaught.0)
    }
}

fn read_id(reader: &mut Reader<'_>) -> Result<DescriptorId, DeserializeError> {
    reader.array().map(DescriptorId)
}

/// Core asserts this: every key of the range has the identifier, or is too short to have one.
fn same_id(found: &DescriptorId, id: &DescriptorId) -> Result<(), Failure> {
    if found == id {
        Ok(())
    } else {
        Err(corrupt(
            "A descriptor's record has another descriptor's identifier",
        ))
    }
}

fn read_secret(reader: &mut Reader<'_>) -> Result<SecretBytes, DeserializeError> {
    reader.bytes().map(SecretBytes::new)
}

fn read_locator(reader: &mut Reader<'_>) -> Result<Locator, DeserializeError> {
    read_i32(reader)?;
    Ok(Locator(reader.vector(|r| r.array().map(BlockHash))?))
}

/// W4 (`core:src/wallet/walletdb.cpp:1196-1197`, WF-122): the version of this release, when the record has another. Only after `LOAD_OK`.
pub fn write_version(
    batch: &mut WalletBatch<'_>,
    wallet: &mut LoadedWallet,
) -> Result<(), BatchError> {
    if wallet.result != DbErrors::LoadOk || wallet.last_client == Some(CLIENT_VERSION) {
        return Ok(());
    }
    batch.write_version(CLIENT_VERSION)?;
    wallet.last_client = Some(CLIENT_VERSION);
    Ok(())
}

/// W5 (`ReorderTransactions`, `core:src/wallet/wallet.cpp:925-980`): positions for the transactions that have none, by the time they were
/// received. Core calls it when [`LoadedWallet::any_unordered`], after `LOAD_OK`, and an error is `LOAD_FAIL`.
///
/// Transactions of the same time are in the order of their identifiers; Core's order for them changes from run to run.
pub fn reorder_transactions(
    batch: &mut WalletBatch<'_>,
    wallet: &mut LoadedWallet,
) -> Result<(), BatchError> {
    let mut by_time: Vec<(u32, Txid)> = wallet
        .txs
        .iter()
        .map(|(txid, tx)| (tx.time_received, *txid))
        .collect();
    by_time.sort_unstable();
    let mut changed: BTreeMap<Txid, i64> = BTreeMap::new();
    let mut next = 0_i64;
    let mut inserted: Vec<i64> = Vec::new();
    for (_, txid) in by_time {
        let Some(tx) = wallet.txs.get(&txid) else {
            continue;
        };
        if tx.order_pos == -1 {
            changed.insert(txid, next);
            inserted.push(next);
            next = next.saturating_add(1);
            continue;
        }
        let below = inserted.iter().filter(|start| tx.order_pos >= **start);
        let shift = i64::try_from(below.count()).unwrap_or(i64::MAX);
        let position = tx.order_pos.saturating_add(shift);
        next = next.max(position.saturating_add(1));
        if shift != 0 {
            changed.insert(txid, position);
        }
    }
    let txs = changed
        .iter()
        .filter_map(|(txid, position)| {
            let mut tx = wallet.txs.get(txid)?.clone();
            tx.order_pos = *position;
            Some(tx)
        })
        .collect::<Vec<_>>();
    batch.atomically(|batch| {
        for tx in &txs {
            batch.write_tx_metadata(tx)?;
        }
        batch.write_order_pos_next(next)
    })?;
    wallet.order_pos_next = next;
    for tx in txs {
        wallet.txs.insert(tx.txid(), tx);
    }
    Ok(())
}

/// W7 (`core:src/wallet/walletdb.cpp:1210-1223`): the master keys of a wallet without private keys, which older versions could make. Only
/// after `LOAD_OK`. An error is `CORRUPT`.
pub fn remove_extraneous_master_keys(
    batch: &mut WalletBatch<'_>,
    wallet: &mut LoadedWallet,
    log: &Log,
) -> Result<(), BatchError> {
    if wallet.result != DbErrors::LoadOk
        || !wallet.flags.has(WalletFlags::DISABLE_PRIVATE_KEYS)
        || wallet.master_keys.is_empty()
        || wallet.have_crypted_keys()
    {
        return Ok(());
    }
    log.info("Detected extraneous encryption keys in this wallet without private keys. Removing extraneous encryption keys.");
    batch.atomically(|batch| {
        for id in wallet.master_keys.keys() {
            batch.erase_master_key(*id).inspect_err(|_| {
                log.info(format!(
                    "Error: Unable to remove extraneous encryption key '{id}'. Wallet corrupt."
                ));
            })?;
        }
        Ok(())
    })?;
    wallet.master_keys.clear();
    Ok(())
}

/// W8 (`core:src/wallet/walletdb.cpp:1076-1082`, `core:src/wallet/wallet.cpp:1342-1430`): abandons every coinbase that is in no block, and what
/// spends it. Core does it whatever the result is so far; with a chain it first makes a transaction whose block is not in the
/// chain inactive, which is for the caller to do in [`WalletTx::state`]. The answer is whether anything was written.
pub fn abandon_coinbases(
    batch: &mut WalletBatch<'_>,
    wallet: &mut LoadedWallet,
) -> Result<bool, BatchError> {
    let mut spenders: BTreeMap<OutPoint, Vec<Txid>> = BTreeMap::new();
    for (txid, tx) in &wallet.txs {
        if !tx.tx().is_coin_base() {
            for input in &tx.tx().inputs {
                spenders.entry(input.prevout).or_default().push(*txid);
            }
        }
    }
    let mut todo: BTreeSet<Txid> = wallet
        .txs
        .iter()
        .filter(|(_, tx)| tx.tx().is_coin_base() && tx.is_inactive())
        .map(|(txid, _)| *txid)
        .collect();
    let mut abandoned: BTreeMap<Txid, WalletTx> = BTreeMap::new();
    while let Some(txid) = todo.pop_first() {
        let Some(tx) = wallet.txs.get(&txid) else {
            continue;
        };
        // Core asserts that a spender is neither in a block nor in the mempool; a file can say it is.
        if abandoned.contains_key(&txid)
            || !(matches!(tx.state, TxState::Inactive { abandoned: false })
                || matches!(tx.state, TxState::Unrecognized { .. }))
        {
            continue;
        }
        let mut tx = tx.clone();
        tx.state = TxState::Inactive { abandoned: true };
        for index in 0..tx.tx().outputs.len() {
            let Ok(index) = u32::try_from(index) else {
                break;
            };
            if let Some(spending) = spenders.get(&OutPoint { txid, index }) {
                todo.extend(spending);
            }
        }
        abandoned.insert(txid, tx);
    }
    if abandoned.is_empty() {
        return Ok(false);
    }
    batch.atomically(|batch| {
        for tx in abandoned.values() {
            batch.write_tx_metadata(tx)?;
        }
        Ok::<_, BatchError>(())
    })?;
    wallet.txs.extend(abandoned);
    Ok(true)
}

#[cfg(test)]
mod tests;
