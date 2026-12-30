//! A descriptor with what a wallet keeps about it: `WalletDescriptor` and `GenerateWalletDescriptor`
//! (`core:src/wallet/walletutil.h:62-150`, `core:src/wallet/walletutil.cpp:35-113`).

use std::sync::{Arc, OnceLock};

use rbw_descriptor::{Descriptor, DescriptorCache, FlatSigningProvider, OutputType, parse};
use rbw_keys::hash::sha256;
use rbw_keys::key_io::encode_ext_pub_key;
use rbw_keys::{AddressParams, ExtPubKey, SecretBytes, params};
use rbw_walletdb::load::{DescriptorError, LoadedDescriptor};
use rbw_walletdb::records;
use rbw_walletdb::sqlite::BatchError;
use rbw_walletdb::wallet_batch::WalletBatch;
use zeroize::Zeroizing;

use crate::redacted_debug;
use crate::spkm::SpkmError;

/// `WalletDescriptor` (`core:src/wallet/walletutil.h:63-148`): a descriptor, the range of indexes that is watched, the next index
/// to give out, the creation time and the cache.
#[derive(Clone)]
pub struct WalletDescriptor {
    range_start: i32,
    next_index: i32,
    range_end: i32,
    canonical_hash: OnceLock<[u8; 32]>,
    descriptor: Arc<Descriptor>,
    /// When it was made, in seconds. A scan of the chain starts there.
    pub creation_time: u64,
    /// The extended public keys that are known.
    pub cache: DescriptorCache,
}

redacted_debug! {
    WalletDescriptor => "WalletDescriptor",
}

impl WalletDescriptor {
    /// The constructor (`core:src/wallet/walletutil.h:132-138`). The range of a descriptor that is not ranged is `[0, 1)`,
    /// whatever is given.
    pub fn new(
        descriptor: Arc<Descriptor>,
        creation_time: u64,
        range_start: i32,
        range_end: i32,
        next_index: i32,
    ) -> Self {
        let (range_start, range_end) = if descriptor.is_range() {
            (range_start, range_end)
        } else {
            (0, 1)
        };
        Self {
            range_start,
            next_index,
            range_end,
            canonical_hash: OnceLock::new(),
            descriptor,
            creation_time,
            cache: DescriptorCache::new(),
        }
    }

    /// `FromStream` (`core:src/wallet/walletutil.h:111-129`) of a record. The cache is empty.
    ///
    /// The text of [`DescriptorError::Invalid`] can have a part of the descriptor in it. It is for the load, which does not
    /// show it.
    pub fn from_record(
        record: &records::WalletDescriptor,
        params: &'static AddressParams,
    ) -> Result<Self, DescriptorError> {
        let descriptor = parse_one(record.descriptor.expose(), params)?;
        Ok(Self::new(
            Arc::new(descriptor),
            record.creation_time,
            record.range_start,
            record.range_end,
            record.next_index,
        ))
    }

    /// The descriptor of a load, with the caches it found (`core:src/wallet/walletdb.cpp:809-840`).
    pub fn from_loaded(
        loaded: &LoadedDescriptor,
        params: &'static AddressParams,
    ) -> Result<Self, DescriptorError> {
        let mut own = Self::from_record(&loaded.value, params)?;
        for (&key_index, key) in &loaded.cache.parents {
            own.cache.cache_parent(key_index, key.clone());
        }
        for (&key_index, keys) in &loaded.cache.derived {
            for (&position, key) in keys {
                own.cache.cache_derived(key_index, position, key.clone());
            }
        }
        for (&key_index, key) in &loaded.cache.last_hardened {
            own.cache.cache_last_hardened(key_index, key.clone());
        }
        Ok(own)
    }

    /// `Serialize` (`core:src/wallet/walletutil.h:104-109`): the record. The text is the public one with its checksum (WF-051).
    pub fn to_record(&self) -> records::WalletDescriptor {
        let text = self.descriptor.to_string();
        records::WalletDescriptor {
            descriptor: SecretBytes::new(text.expose().as_bytes().to_vec()),
            creation_time: self.creation_time,
            next_index: self.next_index,
            range_start: self.range_start,
            range_end: self.range_end,
        }
    }

    /// Whether a load takes the record's text ([`WalletDescriptor::from_record`]). The parser does not look at every path of
    /// `<a;b>` as it does at a descriptor of its own, and a wallet with a record it refuses is not loaded at all.
    ///
    /// The text of [`DescriptorError::Invalid`] can have a part of the descriptor in it.
    pub fn check_text(
        descriptor: &Descriptor,
        params: &'static AddressParams,
    ) -> Result<(), DescriptorError> {
        parse_one(descriptor.to_string().expose().as_bytes(), params).map(|_| ())
    }

    /// The descriptor.
    pub fn descriptor(&self) -> &Arc<Descriptor> {
        &self.descriptor
    }

    /// `GetStart`: the first index.
    pub fn start(&self) -> i32 {
        self.range_start
    }

    /// `GetNext`: the index of the next address.
    pub fn next(&self) -> i32 {
        self.next_index
    }

    /// `GetEnd`: the index after the last one.
    pub fn end(&self) -> i32 {
        self.range_end
    }

    /// `IncNext`.
    pub fn inc_next(&mut self) {
        self.next_index = self.next_index.saturating_add(1);
    }

    /// `DecNext`.
    pub fn dec_next(&mut self) {
        self.next_index = self.next_index.saturating_sub(1);
    }

    /// `SetEnd`. An error where Core's check fails, for a descriptor that is not ranged and another end than 1.
    pub fn set_end(&mut self, end: i32) -> Result<(), SpkmError> {
        if !self.descriptor.is_range() && end != 1 {
            return Err(SpkmError::Internal(
                "the range of a descriptor that is not ranged ends at 1",
            ));
        }
        self.range_end = end;
        Ok(())
    }

    /// `UpdateFrom` (`core:src/wallet/walletutil.cpp:88-98`): everything but the descriptor, from one that is canonically
    /// equivalent. Nothing from another.
    pub fn update_from(&mut self, other: &Self) {
        if !self.is_canonically_equivalent(other) {
            return;
        }
        self.range_start = other.range_start;
        self.next_index = other.next_index;
        self.range_end = other.range_end;
        self.creation_time = other.creation_time;
        self.cache = other.cache.clone();
    }

    /// `IsCanonicallyEquivalent` (`core:src/wallet/walletutil.cpp:110-113`): whether the texts are the same with `h` for every
    /// hardened step.
    pub fn is_canonically_equivalent(&self, other: &Self) -> bool {
        self.canonical_hash() == other.canonical_hash()
    }

    /// `GetCanonicalHash` (`core:src/wallet/walletutil.cpp:100-108`).
    fn canonical_hash(&self) -> &[u8; 32] {
        self.canonical_hash
            .get_or_init(|| sha256(self.descriptor.to_canonical_string().expose().as_bytes()))
    }
}

/// `Parse` with a required checksum, of what may be one descriptor only.
pub(crate) fn parse_one(
    text: &[u8],
    params: &'static AddressParams,
) -> Result<Descriptor, DescriptorError> {
    // Core's parser takes any bytes. The characters of a descriptor are ASCII, so it refuses any other byte as it refuses
    // any other character.
    let text: Zeroizing<String> = Zeroizing::new(match std::str::from_utf8(text) {
        Ok(text) => text.to_owned(),
        Err(_) => text.iter().map(|&byte| char::from(byte)).collect(),
    });
    let mut keys = FlatSigningProvider::default();
    let mut descriptors = parse(&text, params, &mut keys, /* require_checksum */ true)
        .map_err(|error| DescriptorError::Invalid(error.message().to_owned()))?;
    match (descriptors.pop(), descriptors.is_empty()) {
        (Some(descriptor), true) => Ok(descriptor),
        _ => Err(DescriptorError::Multipath),
    }
}

/// `GenerateWalletDescriptor` (`core:src/wallet/walletutil.cpp:35-86`): the descriptor of BIP44, 49, 84 or 86 for a master key.
/// `creation_time` is the time now, which Core asks itself.
///
/// `None` for [`OutputType::Unknown`], where Core asserts.
pub fn generate_wallet_descriptor(
    master_key: &ExtPubKey,
    output_type: OutputType,
    internal: bool,
    creation_time: u64,
    params: &'static AddressParams,
) -> Option<WalletDescriptor> {
    let (prefix, purpose, suffix) = match output_type {
        OutputType::Legacy => ("pkh(", "/44h", "/*)"),
        OutputType::P2shSegwit => ("sh(wpkh(", "/49h", "/*))"),
        OutputType::Bech32 => ("wpkh(", "/84h", "/*)"),
        OutputType::Bech32m => ("tr(", "/86h", "/*)"),
        OutputType::Unknown => return None,
    };
    let xpub = encode_ext_pub_key(master_key, params)?;
    // "Mainnet derives at 0', testnet and regtest derive at 1'": every chain but main is a test chain
    // (`core:src/kernel/chainparams.h:98`).
    let coin = if *params == params::MAIN {
        "/0h"
    } else {
        "/1h"
    };
    let branch = if internal { "/1" } else { "/0" };
    let mut text = Zeroizing::new(String::with_capacity(160));
    for part in [prefix, xpub.expose(), purpose, coin, "/0h", branch, suffix] {
        text.push_str(part);
    }
    let mut keys = FlatSigningProvider::default();
    let mut descriptors = parse(&text, params, &mut keys, /* require_checksum */ false).ok()?;
    Some(WalletDescriptor::new(
        Arc::new(descriptors.pop()?),
        creation_time,
        0,
        0,
        0,
    ))
}

/// `WriteDescriptorCacheItems` (`core:src/wallet/walletdb.cpp:270-290`). Core's maps have no order; these are written in the order
/// of their numbers.
pub fn write_descriptor_cache_items(
    batch: &mut WalletBatch<'_>,
    id: records::DescriptorId,
    cache: &DescriptorCache,
) -> Result<(), BatchError> {
    for (&key_index, key) in cache.parents() {
        batch.write_descriptor_cache(id, key_index, None, key)?;
    }
    for (&key_index, keys) in cache.all_derived() {
        for (&position, key) in keys {
            batch.write_descriptor_cache(id, key_index, Some(position), key)?;
        }
    }
    for (&key_index, key) in cache.all_last_hardened() {
        batch.write_descriptor_last_hardened_cache(id, key_index, key)?;
    }
    Ok(())
}
