//! A legacy wallet's keys and scripts, loaded for `migratewallet` and for nothing else: `LegacyDataSPKM`
//! (`core:src/wallet/scriptpubkeyman.cpp:86-532`) and the loading of its records, `LoadLegacyWalletRecords`
//! (`core:src/wallet/walletdb.cpp:302-445`, `:544-749`).
//!
//! The records come from [`rbw_bdb::Records`]. The order of the types, the results and the log lines are Core's. Where Core
//! lets an exception through to `LoadWallet`, which logs it and ends the load as `CORRUPT`
//! (`core:src/wallet/walletdb.cpp:1175-1186`), [`load`] does the same.
//!
//! Stricter than Core:
//!
//! * A `key` record whose hash is right is not loaded when its private key is not the one of its public key (`spec/05`
//!   WF-060). Core does not look then (`core:src/wallet/walletdb.cpp:330-341`).
//! * Plain and encrypted keys in one wallet are refused, at the first `ckey` record, as `CORRUPT` with a text of ours. Core
//!   asserts (`core:src/wallet/scriptpubkeyman.cpp:337`).

use std::collections::{BTreeMap, BTreeSet};

use rbw_bdb::Records;
use rbw_descriptor::signing_provider::{ScriptId, SigningProvider};
use rbw_keys::bip32::KeyOriginInfo;
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::hash::{hash256, ripemd160};
use rbw_keys::key::Key;
use rbw_keys::key_io::encode_destination;
use rbw_keys::keypath::parse_hd_keypath;
use rbw_keys::pubkey::{KeyId, PubKey};
use rbw_keys::script::{MAX_SCRIPT_ELEMENT_SIZE, Script};
use rbw_keys::serialize::{DeserializeError, Reader};
use rbw_keys::solver::{TxoutType, script_for_raw_pub_key, solve};
use rbw_keys::{AddressParams, SecretBytes};
use rbw_walletdb::DecodeError;
use rbw_walletdb::error::DbErrors;
use rbw_walletdb::log::Log;

use crate::crypter::{KeyingMaterial, decrypt_key};
use crate::redacted_debug;

/// `BIP32_HARDENED_FLAG`.
const HARDENED: u32 = 0x8000_0000;

/// `CKeyMetadata` (`core:src/wallet/walletdb.h:136-185`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct KeyMetadata {
    /// `nVersion`.
    pub version: i32,
    /// `nCreateTime`, in seconds.
    pub create_time: i64,
    /// `hdKeypath`, as stored.
    pub hd_keypath: Vec<u8>,
    /// `hd_seed_id`, zero when there is none.
    pub hd_seed_id: [u8; 20],
    /// `key_origin`.
    pub key_origin: KeyOriginInfo,
    /// `has_key_origin`.
    pub has_key_origin: bool,
}

/// `CKeyMetadata::VERSION_WITH_HDDATA` and `VERSION_WITH_KEY_ORIGIN` (`core:src/wallet/walletdb.h:140-141`).
const VERSION_WITH_HDDATA: i32 = 10;
const VERSION_WITH_KEY_ORIGIN: i32 = 12;

impl KeyMetadata {
    /// `SERIALIZE_METHODS` (`core:src/wallet/walletdb.h:160-171`). Bytes after the fields are left, as in Core.
    fn read(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        let version = i32::from_le_bytes(reader.array()?);
        let create_time = reader.i64()?;
        let mut meta = Self {
            version,
            create_time,
            ..Self::default()
        };
        if version >= VERSION_WITH_HDDATA {
            meta.hd_keypath = reader.bytes()?;
            meta.hd_seed_id = reader.array()?;
        }
        if version >= VERSION_WITH_KEY_ORIGIN {
            meta.key_origin.fingerprint = reader.array()?;
            let count = reader.compact_size()?;
            let mut path = Vec::new();
            for _ in 0..count {
                path.push(reader.u32()?);
            }
            meta.key_origin.path = path;
            meta.has_key_origin = reader.u8()? != 0;
        }
        Ok(meta)
    }

    fn is_seed(&self) -> bool {
        self.hd_keypath == b"s" || self.hd_keypath == b"m"
    }
}

redacted_debug! {
    KeyMetadata => "KeyMetadata",
}

/// `CHDChain` (`core:src/wallet/walletdb.h:93-134`).
#[derive(Clone, PartialEq, Eq)]
pub struct HdChain {
    /// `nVersion`.
    pub version: i32,
    /// `nExternalChainCounter`.
    pub external_counter: u32,
    /// `nInternalChainCounter`.
    pub internal_counter: u32,
    /// `seed_id`, zero when there is none.
    pub seed_id: [u8; 20],
}

/// `CHDChain::VERSION_HD_BASE` and `VERSION_HD_CHAIN_SPLIT` (`core:src/wallet/walletdb.h:103-104`).
pub const VERSION_HD_BASE: i32 = 1;
/// The version from which a chain has an internal counter.
pub const VERSION_HD_CHAIN_SPLIT: i32 = 2;

impl Default for HdChain {
    /// `SetNull` (`core:src/wallet/walletdb.h:118-124`).
    fn default() -> Self {
        Self {
            version: VERSION_HD_CHAIN_SPLIT,
            external_counter: 0,
            internal_counter: 0,
            seed_id: [0; 20],
        }
    }
}

impl HdChain {
    fn read(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        let version = i32::from_le_bytes(reader.array()?);
        let external_counter = reader.u32()?;
        let seed_id = reader.array()?;
        let internal_counter = if version >= VERSION_HD_CHAIN_SPLIT {
            reader.u32()?
        } else {
            0
        };
        Ok(Self {
            version,
            external_counter,
            internal_counter,
            seed_id,
        })
    }

    /// Whether `seed_id` is set.
    pub fn has_seed(&self) -> bool {
        self.seed_id != [0; 20]
    }
}

redacted_debug! {
    HdChain => "HdChain",
}

/// `LegacyDataSPKM`: the keys and scripts of a legacy wallet.
#[derive(Default)]
pub struct LegacyData {
    /// `mapKeys`.
    keys: BTreeMap<KeyId, Key>,
    /// `mapCryptedKeys`.
    crypted_keys: BTreeMap<KeyId, (PubKey, SecretBytes)>,
    /// `mapScripts`.
    scripts: BTreeMap<ScriptId, Script>,
    /// `setWatchOnly`.
    watch_only: BTreeSet<Script>,
    /// `mapWatchKeys`.
    watch_keys: BTreeMap<KeyId, PubKey>,
    /// `mapKeyMetadata`.
    key_metadata: BTreeMap<KeyId, KeyMetadata>,
    /// `m_script_metadata`.
    script_metadata: BTreeMap<ScriptId, KeyMetadata>,
    /// `m_hd_chain`.
    hd_chain: HdChain,
    /// `m_inactive_hd_chains`.
    inactive_hd_chains: BTreeMap<[u8; 20], HdChain>,
    /// `fDecryptionThoroughlyChecked`.
    decryption_checked: bool,
    /// `m_storage.HasEncryptionKeys()`: the wallet has `mkey` records.
    has_encryption_keys: bool,
    /// The wallet's master key, once it is unlocked.
    master_key: Option<KeyingMaterial>,
    /// The chain, for the address in a log line.
    params: Option<&'static AddressParams>,
}

redacted_debug! {
    LegacyData => "LegacyData",
}

/// The end of a load: what `LoadWallet` logs.
struct Uncaught(String);

impl From<DeserializeError> for Uncaught {
    fn from(error: DeserializeError) -> Self {
        Self(DecodeError::Stream(error).to_string())
    }
}

/// What a load gives.
#[derive(Debug)]
pub struct Loaded {
    /// The keys and scripts.
    pub data: LegacyData,
    /// The highest result of the records.
    pub result: DbErrors,
}

/// The prefix of a record type: its name, serialized.
fn prefix(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len().saturating_add(1));
    out.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(name.as_bytes());
    out
}

/// How many records `LoadRecords` saw.
struct Walk {
    result: DbErrors,
    records: u32,
}

/// `LoadRecords` (`core:src/wallet/walletdb.cpp:471-505`): `each` gets the key after the type, and the value. A record's result
/// other than `LOAD_OK` logs its text; an `Err` ends the load.
fn walk(
    records: &Records,
    name: &str,
    log: &Log,
    mut each: impl FnMut(&mut Reader<'_>, &[u8]) -> Result<(DbErrors, String), Uncaught>,
) -> Result<Walk, Uncaught> {
    let mut walk = Walk {
        result: DbErrors::LoadOk,
        records: 0,
    };
    let prefix = prefix(name);
    for (key, value) in records.with_prefix(&prefix) {
        let mut key = Reader::new(key);
        // Core asserts that the type read back is the prefix's; a longer name with the same prefix is not.
        if key.bytes()? != name.as_bytes() {
            continue;
        }
        let (result, text) = each(&mut key, value)?;
        if result != DbErrors::LoadOk {
            log.info(text);
        }
        walk.result = walk.result.max(result);
        walk.records = walk.records.saturating_add(1);
    }
    Ok(walk)
}

/// Core's texts of a record that is refused.
const PUB_KEY_CORRUPT: &str = "Error reading wallet database: CPubKey corrupt";
const PAIR_CORRUPT: &str = "Error reading wallet database: CPubKey/CPrivKey corrupt";
const PRIV_KEY_CORRUPT: &str = "Error reading wallet database: CPrivKey corrupt";
const CRYPTED_CORRUPT: &str = "Error reading wallet database: Encrypted key corrupt";
/// Ours (WF-060).
const PAIR_MISMATCH: &str =
    "Error reading wallet database: unencrypted key does not belong to its public key";
/// Ours, where Core asserts.
const MIXED_KEYS: &str =
    "Error reading wallet database: unencrypted and encrypted keys in one wallet";

/// What a record's function answers: its result and the text that is logged when it is not `LOAD_OK`.
fn ok() -> Result<(DbErrors, String), Uncaught> {
    Ok((DbErrors::LoadOk, String::new()))
}

fn refused(result: DbErrors, text: impl Into<String>) -> Result<(DbErrors, String), Uncaught> {
    Ok((result, text.into()))
}

/// The text of an exception that a record's function catches.
fn caught(error: DeserializeError) -> Result<(DbErrors, String), Uncaught> {
    refused(DbErrors::Corrupt, DecodeError::Stream(error).to_string())
}

/// `LoadLegacyWalletRecords` of a wallet without the descriptor flag (`core:src/wallet/walletdb.cpp:544-749`), and the functions it
/// calls. `has_encryption_keys` is whether the wallet has `mkey` records. An `Err` is the text `LoadWallet` logs before it
/// answers `CORRUPT`; it is logged here.
pub fn load(
    records: &Records,
    has_encryption_keys: bool,
    params: &'static AddressParams,
    log: &Log,
) -> Result<Loaded, DbErrors> {
    let mut data = LegacyData {
        has_encryption_keys,
        params: Some(params),
        decryption_checked: true,
        ..LegacyData::default()
    };
    match data.load_records(records, log) {
        Ok(result) => Ok(Loaded { data, result }),
        Err(Uncaught(text)) => {
            log.info(text);
            Err(DbErrors::Corrupt)
        }
    }
}

impl LegacyData {
    fn load_records(&mut self, records: &Records, log: &Log) -> Result<DbErrors, Uncaught> {
        let mut result = DbErrors::LoadOk;

        // `LoadHDChain` (`core:src/wallet/walletdb.cpp:431-445`).
        let hd_chain = walk(records, "hdchain", log, |_, value| {
            match HdChain::read(&mut Reader::new(value)) {
                Ok(chain) => {
                    self.hd_chain = chain;
                    ok()
                }
                Err(error) => caught(error),
            }
        })?;
        result = result.max(hd_chain.result);

        let keys = walk(records, "key", log, |key, value| self.load_key(key, value))?;
        result = result.max(keys.result);

        let crypted = walk(records, "ckey", log, |key, value| {
            self.load_crypted_key(key, value)
        })?;
        result = result.max(crypted.result);

        // Core reads the hash in the key, and does not compare it.
        let scripts = walk(records, "cscript", log, |key, value| {
            key.array::<20>()?;
            let script = Script::from(Reader::new(value).bytes()?);
            self.load_cscript(&script, log);
            ok()
        })?;
        result = result.max(scripts.result);

        let mut hd_chains: BTreeMap<[u8; 20], HdChain> = BTreeMap::new();
        let metadata = walk(records, "keymeta", log, |key, value| {
            let pub_key = PubKey::unserialize(key)?;
            let meta = KeyMetadata::read(&mut Reader::new(value))?;
            let found = self.chain_of(&meta);
            self.key_metadata.insert(pub_key.id(), meta.clone());
            let (internal, index) = match found {
                ChainOf::None => return ok(),
                ChainOf::Refused(text) => return refused(DbErrors::NonCriticalError, text),
                ChainOf::Seed => (false, 0),
                ChainOf::Key { internal, index } => (internal, index),
            };
            let chain = hd_chains.entry(meta.hd_seed_id).or_insert_with(|| HdChain {
                version: VERSION_HD_BASE,
                seed_id: meta.hd_seed_id,
                ..HdChain::default()
            });
            let next = index.saturating_add(1);
            if internal {
                chain.version = VERSION_HD_CHAIN_SPLIT;
                chain.internal_counter = chain.internal_counter.max(next);
            } else {
                chain.external_counter = chain.external_counter.max(next);
            }
            ok()
        })?;
        result = result.max(metadata.result);

        // Core's `Inactive HD chains found but no LegacyDataSPKM` cannot happen: a `keymeta` record makes the manager.
        for (seed_id, chain) in hd_chains {
            if seed_id != self.hd_chain.seed_id {
                self.inactive_hd_chains.insert(seed_id, chain);
            }
        }

        let watch = walk(records, "watchs", log, |key, value| {
            let script = Script::from(key.bytes()?);
            if Reader::new(value).u8()? == b'1' {
                self.add_watch_only(script);
            }
            ok()
        })?;
        result = result.max(watch.result);

        let watch_meta = walk(records, "watchmeta", log, |key, value| {
            let script = Script::from(key.bytes()?);
            let meta = KeyMetadata::read(&mut Reader::new(value))?;
            self.script_metadata.insert(ScriptId::of(&script), meta);
            ok()
        })?;
        result = result.max(watch_meta.result);

        let default_key = walk(
            records,
            "defaultkey",
            log,
            |_, value| match PubKey::unserialize(&mut Reader::new(value)) {
                Ok(pub_key) if pub_key.is_valid() => ok(),
                Ok(_) => refused(
                    DbErrors::Corrupt,
                    "Error reading wallet database: Default Key corrupt",
                ),
                Err(error) => caught(error),
            },
        )?;
        result = result.max(default_key.result);

        let old_keys = walk(records, "wkey", log, |_, _| {
            refused(
                DbErrors::LoadFail,
                "Found unsupported 'wkey' record, try loading with version 0.18",
            )
        })?;
        result = result.max(old_keys.result);

        if result <= DbErrors::NonCriticalError {
            log.info(format!(
                "Legacy Wallet Keys: {} plaintext, {} encrypted, {} w/ metadata, {} total.",
                keys.records,
                crypted.records,
                metadata.records,
                keys.records.saturating_add(crypted.records)
            ));
        }
        Ok(result)
    }

    /// `LoadKey` (`core:src/wallet/walletdb.cpp:302-363`).
    fn load_key(
        &mut self,
        key: &mut Reader<'_>,
        value: &[u8],
    ) -> Result<(DbErrors, String), Uncaught> {
        let pub_key = match PubKey::unserialize(key) {
            Ok(pub_key) => pub_key,
            Err(error) => return caught(error),
        };
        if !pub_key.is_valid() {
            return refused(DbErrors::Corrupt, PUB_KEY_CORRUPT);
        }
        let mut value = Reader::new(value);
        let der = match value.bytes() {
            Ok(der) => SecretBytes::new(der),
            Err(error) => return caught(error),
        };
        // A hash that is not there, or not whole, is none.
        let hash: [u8; 32] = value.array().unwrap_or([0; 32]);
        let checked = hash != [0; 32];
        if checked {
            let mut both = pub_key.as_bytes().to_vec();
            both.extend_from_slice(der.expose());
            let pair_hash = hash256(&both);
            zeroize::Zeroize::zeroize(&mut both);
            if pair_hash != hash {
                return refused(DbErrors::Corrupt, PAIR_CORRUPT);
            }
        }
        let Some(private) = Key::load_unchecked(der.expose(), &pub_key) else {
            return refused(DbErrors::Corrupt, PRIV_KEY_CORRUPT);
        };
        if private.pub_key() != pub_key {
            // Without the hash Core signs and verifies (`CKey::VerifyPubKey`), which fails here.
            return refused(
                DbErrors::Corrupt,
                if checked {
                    PAIR_MISMATCH
                } else {
                    PRIV_KEY_CORRUPT
                },
            );
        }
        // `LegacyDataSPKM::LoadKey` cannot fail.
        self.implicitly_learn(&pub_key);
        self.keys.insert(pub_key.id(), private);
        ok()
    }

    /// `LoadCryptedKey` (`core:src/wallet/walletdb.cpp:365-402`).
    fn load_crypted_key(
        &mut self,
        key: &mut Reader<'_>,
        value: &[u8],
    ) -> Result<(DbErrors, String), Uncaught> {
        let pub_key = match PubKey::unserialize(key) {
            Ok(pub_key) => pub_key,
            Err(error) => return caught(error),
        };
        if !pub_key.is_valid() {
            return refused(DbErrors::Corrupt, PUB_KEY_CORRUPT);
        }
        let mut value = Reader::new(value);
        let secret = match value.bytes() {
            Ok(secret) => SecretBytes::new(secret),
            Err(error) => return caught(error),
        };
        let mut checksum_valid = false;
        if !value.is_empty() {
            let checksum: [u8; 32] = match value.array() {
                Ok(checksum) => checksum,
                Err(error) => return caught(error),
            };
            checksum_valid = hash256(secret.expose()) == checksum;
            if !checksum_valid {
                return refused(DbErrors::Corrupt, CRYPTED_CORRUPT);
            }
        }
        // `LegacyDataSPKM::LoadCryptedKey` (`core:src/wallet/scriptpubkeyman.cpp:323-331`) cannot fail; it asserts that there are
        // no plain keys.
        if !self.keys.is_empty() {
            return refused(DbErrors::Corrupt, MIXED_KEYS);
        }
        if !checksum_valid {
            self.decryption_checked = false;
        }
        self.implicitly_learn(&pub_key);
        self.crypted_keys.insert(pub_key.id(), (pub_key, secret));
        ok()
    }

    /// `LoadCScript` (`core:src/wallet/scriptpubkeyman.cpp:288-301`). The warning has the address in it, as Core's, and is private.
    fn load_cscript(&mut self, script: &Script, log: &Log) {
        if script.len() > MAX_SCRIPT_ELEMENT_SIZE {
            log.private(format!(
                "LoadCScript: Warning: This wallet contains a redeemScript of size {} which exceeds maximum size {} thus can never be redeemed. Do not use address {}.",
                script.len(),
                MAX_SCRIPT_ELEMENT_SIZE,
                self.params.map_or_else(String::new, |params| encode_destination(
                    &Destination::script_hash(script),
                    params
                ))
            ));
            return;
        }
        self.scripts.insert(ScriptId::of(script), script.clone());
    }

    /// What a `keymeta` record says of an HD chain (`core:src/wallet/walletdb.cpp:592-641`).
    fn chain_of(&self, meta: &KeyMetadata) -> ChainOf {
        if meta.version < VERSION_WITH_HDDATA
            || meta.hd_seed_id == [0; 20]
            || meta.hd_keypath.is_empty()
        {
            return ChainOf::None;
        }
        if meta.is_seed() {
            return ChainOf::Seed;
        }
        let path = if meta.has_key_origin {
            meta.key_origin.path.clone()
        } else {
            match std::str::from_utf8(&meta.hd_keypath)
                .ok()
                .and_then(parse_hd_keypath)
            {
                Some(path) => path,
                None => {
                    return ChainOf::Refused(
                        "Error reading wallet database: keymeta with invalid HD keypath".to_owned(),
                    );
                }
            }
        };
        let [first, second, third] = path[..] else {
            return ChainOf::Refused(
                "Error reading wallet database: keymeta found with unexpected path".to_owned(),
            );
        };
        if first != HARDENED {
            return ChainOf::Refused(format!(
                "Unexpected path index of 0x{first:08x} (expected 0x80000000) for the element at index 0"
            ));
        }
        if second != HARDENED && second != (1 | HARDENED) {
            return ChainOf::Refused(format!(
                "Unexpected path index of 0x{second:08x} (expected 0x80000000 or 0x80000001) for the element at index 1"
            ));
        }
        if third & HARDENED == 0 {
            return ChainOf::Refused(format!(
                "Unexpected path index of 0x{third:08x} (expected to be greater than or equal to 0x80000000)"
            ));
        }
        ChainOf::Key {
            internal: second == (1 | HARDENED),
            index: third & !HARDENED,
        }
    }

    /// `ImplicitlyLearnRelatedKeyScripts` (`core:src/script/signingprovider.cpp:201-220`).
    fn implicitly_learn(&mut self, pub_key: &PubKey) {
        if pub_key.is_compressed() {
            let script = script_for_destination(&Destination::witness_v0_key_hash(pub_key));
            self.scripts.insert(ScriptId::of(&script), script);
        }
    }

    /// `AddWatchOnlyInMem` (`core:src/wallet/scriptpubkeyman.cpp:359-369`).
    fn add_watch_only(&mut self, script: Script) {
        if let (TxoutType::PubKey, solutions) = solve(&script) {
            let pub_key = PubKey::from_slice(solutions.first().map_or(&[][..], Vec::as_slice));
            if pub_key.is_fully_valid() {
                self.implicitly_learn(&pub_key);
                self.watch_keys.insert(pub_key.id(), pub_key);
            }
        }
        self.watch_only.insert(script);
    }

    /// The wallet's master key, after the wallet is unlocked.
    pub fn set_master_key(&mut self, master_key: Option<KeyingMaterial>) {
        self.master_key = master_key;
    }

    /// `m_hd_chain`.
    pub fn hd_chain(&self) -> &HdChain {
        &self.hd_chain
    }

    /// `m_inactive_hd_chains`.
    pub fn inactive_hd_chains(&self) -> &BTreeMap<[u8; 20], HdChain> {
        &self.inactive_hd_chains
    }

    /// The ids of every private key, plain or encrypted.
    pub fn key_ids(&self) -> BTreeSet<KeyId> {
        self.keys
            .keys()
            .chain(self.crypted_keys.keys())
            .copied()
            .collect()
    }

    /// `mapKeyMetadata`.
    pub fn key_metadata(&self, id: &KeyId) -> Option<&KeyMetadata> {
        self.key_metadata.get(id)
    }

    /// `m_script_metadata`.
    pub fn script_metadata(&self, id: &ScriptId) -> Option<&KeyMetadata> {
        self.script_metadata.get(id)
    }

    /// Whether the wallet has `ckey` records.
    pub fn has_crypted_keys(&self) -> bool {
        !self.crypted_keys.is_empty()
    }

    /// `CheckDecryptionKey` (`core:src/wallet/scriptpubkeyman.cpp:214-252`), without the rewrite of the keys with their checksums:
    /// the file is read only. `Err` is Core's exception, or ours where Core asserts that there are no plain keys.
    pub fn check_decryption_key(&mut self, master_key: &KeyingMaterial) -> Result<bool, String> {
        if !self.keys.is_empty() {
            return Err(MIXED_KEYS.to_owned());
        }
        let mut pass = self.crypted_keys.is_empty();
        let mut fail = false;
        for (pub_key, secret) in self.crypted_keys.values() {
            if decrypt_key(master_key, secret.expose(), pub_key).is_none() {
                fail = true;
                break;
            }
            pass = true;
            if self.decryption_checked {
                break;
            }
        }
        if pass && fail {
            return Err("Error unlocking wallet: some keys decrypt but not all. Your wallet file may be corrupt.".to_owned());
        }
        if fail || !pass {
            return Ok(false);
        }
        self.decryption_checked = true;
        Ok(true)
    }

    /// `HaveKey` (`core:src/wallet/scriptpubkeyman.cpp:384-391`).
    pub fn have_key(&self, id: &KeyId) -> bool {
        if !self.has_encryption_keys {
            return self.keys.contains_key(id);
        }
        self.crypted_keys.contains_key(id)
    }

    /// `GetKey` (`core:src/wallet/scriptpubkeyman.cpp:393-410`). An encrypted key needs the master key.
    pub fn get_key(&self, id: &KeyId) -> Option<Key> {
        if !self.has_encryption_keys {
            return self.keys.get(id).cloned();
        }
        let (pub_key, secret) = self.crypted_keys.get(id)?;
        decrypt_key(self.master_key.as_ref()?, secret.expose(), pub_key)
    }

    /// `GetPubKey` (`core:src/wallet/scriptpubkeyman.cpp:443-461`).
    pub fn get_pub_key(&self, id: &KeyId) -> Option<PubKey> {
        let found = if self.has_encryption_keys {
            self.crypted_keys.get(id).map(|(pub_key, _)| *pub_key)
        } else {
            self.keys.get(id).map(Key::pub_key)
        };
        found.or_else(|| self.watch_keys.get(id).copied())
    }

    /// `GetKeyOrigin` (`core:src/wallet/scriptpubkeyman.cpp:412-430`).
    pub fn get_key_origin(&self, id: &KeyId) -> Option<KeyOriginInfo> {
        let meta = self.key_metadata.get(id)?;
        if meta.has_key_origin {
            return Some(meta.key_origin.clone());
        }
        // A single key has itself as the root.
        Some(KeyOriginInfo {
            fingerprint: id.fingerprint(),
            path: Vec::new(),
        })
    }

    /// `GetCScript`.
    pub fn get_cscript(&self, id: &ScriptId) -> Option<Script> {
        self.scripts.get(id).cloned()
    }

    /// `HaveCScript`.
    pub fn have_cscript(&self, id: &ScriptId) -> bool {
        self.scripts.contains_key(id)
    }

    /// `HaveWatchOnly`.
    pub fn have_watch_only(&self, script: &Script) -> bool {
        self.watch_only.contains(script)
    }

    /// `IsMine` (`core:src/wallet/scriptpubkeyman.cpp:202-213`).
    pub fn is_mine(&self, script: &Script) -> bool {
        matches!(
            self.is_mine_inner(script, SigVersion::Top, true),
            IsMine::WatchOnly | IsMine::Spendable
        )
    }

    /// `LegacyWalletIsMineInnerDONOTUSE` (`core:src/wallet/scriptpubkeyman.cpp:86-198`). Recursion is at most three deep: P2SH, then
    /// P2WSH, then nothing that recurses.
    fn is_mine_inner(&self, script: &Script, sigversion: SigVersion, recurse: bool) -> IsMine {
        let mut ret = IsMine::No;
        let (kind, solutions) = solve(script);
        let first = solutions.first().map_or(&[][..], Vec::as_slice);
        match kind {
            TxoutType::NonStandard
            | TxoutType::NullData
            | TxoutType::WitnessUnknown
            | TxoutType::WitnessV1Taproot
            | TxoutType::Anchor => {}
            TxoutType::PubKey => {
                let id = PubKey::from_slice(first).id();
                if !sigversion.permits_uncompressed() && first.len() != 33 {
                    return IsMine::Invalid;
                }
                if self.have_key(&id) {
                    ret = ret.max(IsMine::Spendable);
                }
            }
            TxoutType::WitnessV0KeyHash => {
                if sigversion == SigVersion::WitnessV0 {
                    return IsMine::Invalid;
                }
                let witness = witness_script(first);
                if sigversion == SigVersion::Top && !self.have_cscript(&ScriptId::of(&witness)) {
                    // Only with the P2SH form watched too.
                } else {
                    let hash: [u8; 20] = first.try_into().unwrap_or([0; 20]);
                    let p2pkh = script_for_destination(&Destination::PubKeyHash(hash));
                    ret = ret.max(self.is_mine_inner(&p2pkh, SigVersion::WitnessV0, true));
                }
            }
            TxoutType::PubKeyHash => {
                let id = KeyId(first.try_into().unwrap_or([0; 20]));
                if !sigversion.permits_uncompressed()
                    && self
                        .get_pub_key(&id)
                        .is_some_and(|key| !key.is_compressed())
                {
                    return IsMine::Invalid;
                }
                if self.have_key(&id) {
                    ret = ret.max(IsMine::Spendable);
                }
            }
            TxoutType::ScriptHash => {
                if sigversion != SigVersion::Top {
                    return IsMine::Invalid;
                }
                let id = ScriptId(first.try_into().unwrap_or([0; 20]));
                if let Some(subscript) = self.get_cscript(&id) {
                    ret = ret.max(if recurse {
                        self.is_mine_inner(&subscript, SigVersion::P2sh, true)
                    } else {
                        IsMine::Spendable
                    });
                }
            }
            TxoutType::WitnessV0ScriptHash => {
                if sigversion == SigVersion::WitnessV0 {
                    return IsMine::Invalid;
                }
                let witness = witness_script(first);
                if sigversion == SigVersion::Top && !self.have_cscript(&ScriptId::of(&witness)) {
                    // As for P2WPKH.
                } else {
                    let id = ScriptId(ripemd160(first));
                    if let Some(subscript) = self.get_cscript(&id) {
                        ret = ret.max(if recurse {
                            self.is_mine_inner(&subscript, SigVersion::WitnessV0, true)
                        } else {
                            IsMine::Spendable
                        });
                    }
                }
            }
            TxoutType::Multisig => {
                // Never a bare multisig.
                if sigversion != SigVersion::Top {
                    let keys = solutions
                        .get(1..solutions.len().saturating_sub(1))
                        .unwrap_or_default();
                    if !sigversion.permits_uncompressed() && keys.iter().any(|key| key.len() != 33)
                    {
                        return IsMine::Invalid;
                    }
                    if keys
                        .iter()
                        .all(|key| self.have_key(&PubKey::from_slice(key).id()))
                    {
                        ret = ret.max(IsMine::Spendable);
                    }
                }
            }
        }
        if ret == IsMine::No && self.have_watch_only(script) {
            ret = IsMine::WatchOnly;
        }
        ret
    }

    /// `CanProvide` (`core:src/wallet/scriptpubkeyman.cpp:260-281`), with `signed` doing `ProduceSignature` with
    /// `DUMMY_SIGNATURE_CREATOR` and giving the ids of the keys it made signatures for.
    pub fn can_provide(&self, script: &Script, signed: impl FnOnce(&Script) -> Vec<KeyId>) -> bool {
        match self.is_mine_inner(script, SigVersion::Top, false) {
            IsMine::Spendable | IsMine::WatchOnly => true,
            IsMine::No | IsMine::Invalid => {
                let keys = signed(script);
                !keys.is_empty() && keys.iter().any(|id| self.have_key(id))
            }
        }
    }

    /// `GetCandidateScriptPubKeys` (`core:src/wallet/scriptpubkeyman.cpp:463-507`), in order.
    pub fn candidate_script_pub_keys(&self) -> BTreeSet<Script> {
        let mut candidates = BTreeSet::new();
        let mut add_pub_key = |pub_key: &PubKey| {
            candidates.insert(script_for_raw_pub_key(pub_key));
            candidates.insert(script_for_destination(&Destination::pub_key_hash(pub_key)));
            let wpkh = script_for_destination(&Destination::witness_v0_key_hash(pub_key));
            candidates.insert(script_for_destination(&Destination::script_hash(&wpkh)));
            candidates.insert(wpkh);
        };
        for key in self.keys.values() {
            add_pub_key(&key.pub_key());
        }
        for (pub_key, _) in self.crypted_keys.values() {
            add_pub_key(pub_key);
        }
        let mut add_script = |script: &Script| {
            candidates.insert(script.clone());
            candidates.insert(script_for_destination(&Destination::script_hash(script)));
            let wsh = script_for_destination(&Destination::witness_v0_script_hash(script));
            candidates.insert(script_for_destination(&Destination::script_hash(&wsh)));
            candidates.insert(wsh);
        };
        for script in self.scripts.values() {
            add_script(script);
        }
        for script in &self.watch_only {
            add_script(script);
        }
        candidates
    }

    /// `GetScriptPubKeys` (`core:src/wallet/scriptpubkeyman.cpp:509-522`).
    pub fn script_pub_keys(&self) -> BTreeSet<Script> {
        self.candidate_script_pub_keys()
            .into_iter()
            .filter(|script| self.is_mine(script))
            .collect()
    }

    /// `GetNotMineScriptPubKeys` (`core:src/wallet/scriptpubkeyman.cpp:524-532`).
    pub fn not_mine_script_pub_keys(&self) -> BTreeSet<Script> {
        self.watch_only
            .iter()
            .filter(|script| !self.is_mine(script))
            .cloned()
            .collect()
    }

    /// `LegacySigningProvider` (`core:src/wallet/scriptpubkeyman.h:257-270`): scripts, public keys and origins, never a private
    /// key.
    pub fn solving_provider(&self) -> LegacySigningProvider<'_> {
        LegacySigningProvider(self)
    }
}

/// What a `keymeta` record says of an HD chain.
enum ChainOf {
    None,
    Refused(String),
    Seed,
    Key { internal: bool, index: u32 },
}

/// `IsMineSigVersion` (`core:src/wallet/scriptpubkeyman.cpp:43-48`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum SigVersion {
    Top,
    P2sh,
    WitnessV0,
}

impl SigVersion {
    /// `PermitsUncompressed`.
    fn permits_uncompressed(self) -> bool {
        matches!(self, Self::Top | Self::P2sh)
    }
}

/// `IsMineResult` (`core:src/wallet/scriptpubkeyman.cpp:55-61`), in Core's order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum IsMine {
    No,
    WatchOnly,
    Spendable,
    Invalid,
}

/// `CScript() << OP_0 << program`.
fn witness_script(program: &[u8]) -> Script {
    let mut bytes = Vec::with_capacity(program.len().saturating_add(2));
    bytes.push(0);
    bytes.push(u8::try_from(program.len()).unwrap_or(u8::MAX));
    bytes.extend_from_slice(program);
    Script::from(bytes)
}

/// `LegacySigningProvider`.
pub struct LegacySigningProvider<'a>(&'a LegacyData);

impl SigningProvider for LegacySigningProvider<'_> {
    fn get_cscript(&self, id: &ScriptId) -> Option<Script> {
        self.0.get_cscript(id)
    }

    fn have_cscript(&self, id: &ScriptId) -> bool {
        self.0.have_cscript(id)
    }

    fn get_pub_key(&self, id: &KeyId) -> Option<PubKey> {
        self.0.get_pub_key(id)
    }

    fn get_key_origin(&self, id: &KeyId) -> Option<KeyOriginInfo> {
        self.0.get_key_origin(id)
    }
}

/// The legacy manager as the provider that `HavePrivateKeys` and the dummy signing of `CanProvide` ask: with its private keys.
impl SigningProvider for LegacyData {
    fn get_cscript(&self, id: &ScriptId) -> Option<Script> {
        LegacyData::get_cscript(self, id)
    }

    fn have_cscript(&self, id: &ScriptId) -> bool {
        LegacyData::have_cscript(self, id)
    }

    fn get_pub_key(&self, id: &KeyId) -> Option<PubKey> {
        LegacyData::get_pub_key(self, id)
    }

    fn get_key(&self, id: &KeyId) -> Option<Key> {
        LegacyData::get_key(self, id)
    }

    fn have_key(&self, id: &KeyId) -> bool {
        LegacyData::have_key(self, id)
    }

    fn get_key_origin(&self, id: &KeyId) -> Option<KeyOriginInfo> {
        LegacyData::get_key_origin(self, id)
    }
}
