//! The record types of `spec/05` section 4, as keys and values.
//!
//! A key is the type's name as a string and then the fields; a value is the fields. [`Record::decode`] reads a record of
//! any type: every byte of the key and of the value is accounted for, or it is an error (WF-040). The types only
//! legacy wallets hold and the ones Core never reads are named by [`RecordType`] and not decoded (WF-050), since
//! nothing here may write them.

use std::fmt;

use rbw_keys::SecretBytes;
use rbw_keys::bip32::{EXTKEY_SIZE, ExtPubKey};
use rbw_keys::hash::{HashWriter, sha256};
use rbw_keys::key::Key;
use rbw_keys::pubkey::PubKey;
use rbw_keys::serialize::{DeserializeError, Reader, Sink, write_bytes};
use rbw_keys::transaction::{OutPoint, Transaction, Txid, Wtxid};

use crate::codec::{
    DecodeError, SecretSink, key_of, read_i32, read_slice, read_u64, string, whole,
};
use crate::flags::{UnknownMandatoryFlag, WalletFlags};
use crate::wallet_tx::{BlockHash, WalletTx};

macro_rules! record_types {
    ($($(#[$doc:meta])* $variant:ident = $name:literal),* $(,)?) => {
        /// The types `DBKeys` defines (`core:src/wallet/walletdb.cpp:32-63`).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub enum RecordType {
            $($(#[$doc])* $variant),*
        }

        impl RecordType {
            /// Every type.
            pub const ALL: &[Self] = &[$(Self::$variant),*];

            /// The name a key begins with.
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name),*
                }
            }
        }
    };
}

record_types! {
    /// `acentry`, never read.
    AcEntry = "acentry",
    /// `activeexternalspk`.
    ActiveExternalSpk = "activeexternalspk",
    /// `activeinternalspk`.
    ActiveInternalSpk = "activeinternalspk",
    /// `bestblock_nomerkle`.
    BestBlockNoMerkle = "bestblock_nomerkle",
    /// `bestblock`.
    BestBlock = "bestblock",
    /// `ckey`, legacy.
    CryptedKey = "ckey",
    /// `cscript`, legacy.
    CScript = "cscript",
    /// `defaultkey`, legacy.
    DefaultKey = "defaultkey",
    /// `destdata`.
    DestData = "destdata",
    /// `flags`.
    Flags = "flags",
    /// `hdchain`, legacy.
    HdChain = "hdchain",
    /// `keymeta`, legacy.
    KeyMeta = "keymeta",
    /// `key`, legacy.
    Key = "key",
    /// `lockedutxo`.
    LockedUtxo = "lockedutxo",
    /// `mkey`.
    MasterKey = "mkey",
    /// `minversion`, never read.
    MinVersion = "minversion",
    /// `name`.
    Name = "name",
    /// `wkey`, legacy.
    OldKey = "wkey",
    /// `orderposnext`.
    OrderPosNext = "orderposnext",
    /// `pool`, legacy.
    Pool = "pool",
    /// `purpose`.
    Purpose = "purpose",
    /// `settings`, never read.
    Settings = "settings",
    /// `tx`.
    Tx = "tx",
    /// `wtxvariant`.
    WtxVariant = "wtxvariant",
    /// `version`.
    Version = "version",
    /// `walletdescriptor`.
    WalletDescriptor = "walletdescriptor",
    /// `walletdescriptorcache`.
    WalletDescriptorCache = "walletdescriptorcache",
    /// `walletdescriptorlhcache`.
    WalletDescriptorLhCache = "walletdescriptorlhcache",
    /// `walletdescriptorckey`.
    WalletDescriptorCryptedKey = "walletdescriptorckey",
    /// `walletdescriptorkey`.
    WalletDescriptorKey = "walletdescriptorkey",
    /// `watchmeta`, legacy.
    WatchMeta = "watchmeta",
    /// `watchs`, legacy.
    WatchS = "watchs",
}

impl RecordType {
    /// `LEGACY_TYPES` (`core:src/wallet/walletdb.cpp:64`): a descriptor wallet that has one is refused.
    pub const LEGACY: &[Self] = &[
        Self::CryptedKey,
        Self::CScript,
        Self::DefaultKey,
        Self::HdChain,
        Self::KeyMeta,
        Self::Key,
        Self::OldKey,
        Self::Pool,
        Self::WatchMeta,
        Self::WatchS,
    ];

    /// Whether only legacy wallets hold it.
    pub fn is_legacy(self) -> bool {
        Self::LEGACY.contains(&self)
    }

    /// Whether Core tolerates it and never reads or writes it.
    pub fn is_inert(self) -> bool {
        matches!(self, Self::AcEntry | Self::MinVersion | Self::Settings)
    }

    /// The type with this name.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|t| t.name().as_bytes() == name)
    }

    /// What every key of the type begins with: `str(type)`. The length in front keeps `key` from being the beginning
    /// of `keymeta`.
    pub fn prefix(self) -> Vec<u8> {
        key_of(self.name(), &[])
    }

    /// The type of a key, and the rest of the key. `None` when the key begins with no known type's name.
    pub fn of_key(key: &[u8]) -> Option<(Self, &[u8])> {
        let mut reader = Reader::new(key);
        let name = read_slice(&mut reader).ok()?;
        let rest = reader.take(reader.remaining()).ok()?;
        Some((Self::from_name(name)?, rest))
    }
}

/// The identifier of a descriptor: the hash of its text, or whatever the file says it is (WF-053). `Display` is the
/// reversed hexadecimal of Core's log.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DescriptorId(pub [u8; 32]);

impl DescriptorId {
    /// `CompatDescriptorHash` (`core:src/script/descriptor.cpp:3025-3029`): a single SHA-256. `compat` is the descriptor's text
    /// in the form `ToString(/*compat_format=*/true)` gives, with its checksum; that form is the descriptor crate's (WF-052).
    pub fn of_compat_string(compat: &[u8]) -> Self {
        Self(sha256(compat))
    }
}

impl fmt::Display for DescriptorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        BlockHash(self.0).fmt(f)
    }
}

impl fmt::Debug for DescriptorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DescriptorId(<redacted>)")
    }
}

/// `OutputType` (`core:src/outputtype.h:18-24`) as far as a descriptor can be active for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutputType {
    /// `LEGACY`.
    Legacy = 0,
    /// `P2SH_SEGWIT`.
    P2shSegwit = 1,
    /// `BECH32`.
    Bech32 = 2,
    /// `BECH32M`.
    Bech32m = 3,
}

impl OutputType {
    /// The type of the byte in a key. Core casts any byte; ours above 3 is refused (WF-061).
    pub fn from_byte(byte: u8) -> Option<Self> {
        [Self::Legacy, Self::P2shSegwit, Self::Bech32, Self::Bech32m]
            .get(usize::from(byte))
            .copied()
    }

    /// `FormatOutputType` (`core:src/outputtype.cpp:36-45`).
    pub fn text(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::P2shSegwit => "p2sh-segwit",
            Self::Bech32 => "bech32",
            Self::Bech32m => "bech32m",
        }
    }

    /// The byte in a key.
    pub fn byte(self) -> u8 {
        self as u8
    }
}

/// The value of a `walletdescriptor` record (`core:src/wallet/walletutil.h:104-109`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletDescriptor {
    /// The descriptor's text in its public form, with its checksum. Not parsed here.
    pub descriptor: SecretBytes,
    /// When its first key can have been used.
    pub creation_time: u64,
    /// The next index to hand out.
    pub next_index: i32,
    /// The first index.
    pub range_start: i32,
    /// The index after the last.
    pub range_end: i32,
}

impl WalletDescriptor {
    /// The value's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_bytes(&mut out, self.descriptor.expose());
        out.put(&self.creation_time.to_le_bytes());
        out.put(&self.next_index.to_le_bytes());
        out.put(&self.range_start.to_le_bytes());
        out.put(&self.range_end.to_le_bytes());
        out
    }

    /// The value as it is stored.
    pub fn decode(value: &[u8]) -> Result<Self, DecodeError> {
        whole(value, Self::read)
    }

    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        Ok(Self {
            descriptor: SecretBytes::new(reader.bytes()?),
            creation_time: read_u64(reader)?,
            next_index: read_i32(reader)?,
            range_start: read_i32(reader)?,
            range_end: read_i32(reader)?,
        })
    }

    /// What the constructor makes of the stored range (`core:src/wallet/walletutil.h:132-138`, WF-055): `[0, 1)` unless the
    /// descriptor is ranged.
    #[must_use]
    pub fn with_range(mut self, is_range: bool) -> Self {
        if !is_range {
            self.range_start = 0;
            self.range_end = 1;
        }
        self
    }
}

/// The value of a cache record: an extended public key of 74 bytes whose key is fully valid (WF-056).
pub(crate) fn decode_xpub(value: &[u8]) -> Result<ExtPubKey, DecodeError> {
    const TEXT: &str = "A descriptor cache record does not hold an extended public key";
    let bytes = whole(value, |r| read_slice(r))?;
    let bytes: &[u8; EXTKEY_SIZE] = bytes.try_into().map_err(|_| DecodeError::Rule(TEXT))?;
    ExtPubKey::decode(bytes).ok_or(DecodeError::Rule(TEXT))
}

/// The value of a `walletdescriptorkey` record: the private key's DER and the hash of the pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorKey {
    /// The DER as it is stored.
    pub der: SecretBytes,
    /// `Hash(pubkey, privkey)`: the double SHA-256 of the public key's bytes and the DER's.
    pub hash: [u8; 32],
}

/// `Hash(pubkey, privkey)` (`core:src/wallet/walletdb.cpp:230`, `core:src/hash.h:89-95`): no lengths in between.
pub(crate) fn key_pair_hash(pub_key: &PubKey, der: &[u8]) -> [u8; 32] {
    let mut writer = HashWriter::new();
    writer.put(pub_key.as_bytes());
    writer.put(der);
    writer.get_hash()
}

impl DescriptorKey {
    /// The record's value for a key and its public key.
    pub fn new(pub_key: &PubKey, key: &Key) -> Self {
        let der = key.to_der();
        let hash = key_pair_hash(pub_key, der.expose());
        Self { der, hash }
    }

    /// The value's bytes.
    pub fn encode(&self) -> SecretBytes {
        let der = self.der.expose();
        let mut out = SecretSink::with_capacity(der.len().saturating_add(5 + 32));
        write_bytes(&mut out, der);
        out.put(&self.hash);
        SecretBytes::new(out.into_bytes())
    }

    /// The value as it is stored.
    pub fn decode(value: &[u8]) -> Result<Self, DecodeError> {
        whole(value, Self::read)
    }

    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        Ok(Self {
            der: SecretBytes::new(reader.bytes()?),
            hash: reader.array()?,
        })
    }
}

/// `CMasterKey` (`core:src/wallet/crypter.h:34-64`), the value of an `mkey` record. No cryptography here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterKey {
    /// The encrypted key.
    pub crypted_key: SecretBytes,
    /// The salt, 8 bytes.
    pub salt: Vec<u8>,
    /// The derivation method; only 0 is known.
    pub derivation_method: u32,
    /// The derivation's rounds.
    pub derive_iterations: u32,
    /// Further parameters, always empty.
    pub other_derivation_parameters: Vec<u8>,
}

impl MasterKey {
    /// The value's bytes.
    pub fn encode(&self) -> SecretBytes {
        let mut out = SecretSink::with_capacity(96);
        write_bytes(&mut out, self.crypted_key.expose());
        write_bytes(&mut out, &self.salt);
        out.put(&self.derivation_method.to_le_bytes());
        out.put(&self.derive_iterations.to_le_bytes());
        write_bytes(&mut out, &self.other_derivation_parameters);
        SecretBytes::new(out.into_bytes())
    }

    /// The value as it is stored.
    pub fn decode(value: &[u8]) -> Result<Self, DecodeError> {
        whole(value, Self::read)
    }

    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        Ok(Self {
            crypted_key: SecretBytes::new(reader.bytes()?),
            salt: reader.bytes()?,
            derivation_method: reader.u32()?,
            derive_iterations: reader.u32()?,
            other_derivation_parameters: reader.bytes()?,
        })
    }
}

/// `CBlockLocator` (`core:src/primitives/block.h:118-138`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Locator(pub Vec<BlockHash>);

impl Locator {
    /// `DUMMY_VERSION`.
    const VERSION: i32 = 70016;

    /// The value's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.put(&Self::VERSION.to_le_bytes());
        rbw_keys::serialize::write_compact_size(
            &mut out,
            u64::try_from(self.0.len()).unwrap_or(u64::MAX),
        );
        for hash in &self.0 {
            out.put(&hash.0);
        }
        out
    }

    /// The value as it is stored. Any version is accepted, as in Core.
    pub fn decode(value: &[u8]) -> Result<Self, DecodeError> {
        whole(value, |r| {
            read_i32(r)?;
            Ok::<_, DeserializeError>(Self(r.vector(|r| r.array().map(BlockHash))?))
        })
    }

    /// The heights `LocatorEntries` takes hashes at, from the tip back to the genesis block
    /// (`core:src/chain.cpp:26-43`, WF-068): eleven steps of one, and then steps that double.
    pub fn heights(tip: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let (mut height, mut step) = (tip, 1_u32);
        loop {
            out.push(height);
            if height == 0 {
                return out;
            }
            height = height.saturating_sub(step);
            if out.len() > 10 {
                step = step.saturating_mul(2);
            }
        }
    }
}

/// `AddressPurpose` (`core:src/wallet/types.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// `receive`.
    Receive,
    /// `send`.
    Send,
    /// `refund`.
    Refund,
}

impl Purpose {
    /// `PurposeFromString` (`core:src/wallet/wallet.h:290-296`).
    pub fn from_text(text: &[u8]) -> Option<Self> {
        match text {
            b"receive" => Some(Self::Receive),
            b"send" => Some(Self::Send),
            b"refund" => Some(Self::Refund),
            _ => None,
        }
    }

    /// `PurposeToString` (`core:src/wallet/wallet.h:280-288`).
    pub fn text(self) -> &'static str {
        match self {
            Self::Receive => "receive",
            Self::Send => "send",
            Self::Refund => "refund",
        }
    }
}

/// A receive request of Bitcoin-Qt: `RecentRequestEntry` (`core:src/qt/recentrequeststablemodel.h:18-34`), the value of a
/// `destdata` record whose key begins with `rr`. The texts are Qt strings in UTF-8, kept as bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceiveRequest {
    /// `nVersion`.
    pub version: i32,
    /// The number in the key.
    pub id: i64,
    /// When, in seconds.
    pub date: u32,
    /// The recipient's `nVersion`.
    pub recipient_version: i32,
    /// The address.
    pub address: Vec<u8>,
    /// The label.
    pub label: Vec<u8>,
    /// The amount, in satoshis.
    pub amount: i64,
    /// The message.
    pub message: Vec<u8>,
    /// A BIP 70 request.
    pub payment_request: Vec<u8>,
    /// Its merchant.
    pub authenticated_merchant: Vec<u8>,
}

impl fmt::Debug for ReceiveRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReceiveRequest(<redacted>)")
    }
}

impl ReceiveRequest {
    /// The bytes of the request, which the record holds as a string.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.put(&self.version.to_le_bytes());
        out.put(&self.id.to_le_bytes());
        out.put(&self.date.to_le_bytes());
        out.put(&self.recipient_version.to_le_bytes());
        write_bytes(&mut out, &self.address);
        write_bytes(&mut out, &self.label);
        out.put(&self.amount.to_le_bytes());
        write_bytes(&mut out, &self.message);
        write_bytes(&mut out, &self.payment_request);
        write_bytes(&mut out, &self.authenticated_merchant);
        out
    }

    /// The request in those bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        whole(bytes, |r| {
            Ok::<_, DeserializeError>(Self {
                version: read_i32(r)?,
                id: r.i64()?,
                date: r.u32()?,
                recipient_version: read_i32(r)?,
                address: r.bytes()?,
                label: r.bytes()?,
                amount: r.i64()?,
                message: r.bytes()?,
                payment_request: r.bytes()?,
                authenticated_merchant: r.bytes()?,
            })
        })
    }
}

/// A record of a type Core reads in a descriptor wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// `walletdescriptor`.
    WalletDescriptor {
        /// The descriptor.
        id: DescriptorId,
        /// Its record.
        value: WalletDescriptor,
    },
    /// `walletdescriptorcache`: the parent's key, or with an index a derived one.
    DescriptorCache {
        /// The descriptor.
        id: DescriptorId,
        /// The key expression's position.
        key_index: u32,
        /// The derivation index.
        derivation_index: Option<u32>,
        /// The key.
        xpub: ExtKeyValue,
    },
    /// `walletdescriptorlhcache`.
    DescriptorLastHardened {
        /// The descriptor.
        id: DescriptorId,
        /// The key expression's position.
        key_index: u32,
        /// The key.
        xpub: ExtKeyValue,
    },
    /// `walletdescriptorkey`.
    DescriptorKey {
        /// The descriptor.
        id: DescriptorId,
        /// The public key.
        pub_key: PubKey,
        /// The private one.
        value: DescriptorKey,
    },
    /// `walletdescriptorckey`.
    DescriptorCryptedKey {
        /// The descriptor.
        id: DescriptorId,
        /// The public key.
        pub_key: PubKey,
        /// The encrypted private one.
        secret: SecretBytes,
    },
    /// `activeexternalspk` and `activeinternalspk`.
    ActiveSpk {
        /// For change.
        internal: bool,
        /// The address type.
        output_type: OutputType,
        /// The descriptor.
        id: DescriptorId,
    },
    /// `mkey`.
    MasterKey {
        /// Its number.
        id: u32,
        /// The key.
        value: MasterKey,
    },
    /// `tx`. The variants of the [`WalletTx`] are records of their own.
    Tx(Box<WalletTx>),
    /// `wtxvariant`. The key is the transaction's two identifiers.
    WtxVariant(Transaction),
    /// `name`.
    Name {
        /// The address, as `EncodeDestination` gives it.
        address: SecretBytes,
        /// The label.
        label: SecretBytes,
    },
    /// `purpose`.
    Purpose {
        /// The address.
        address: SecretBytes,
        /// The purpose, whatever it says.
        purpose: SecretBytes,
    },
    /// `destdata`.
    DestData {
        /// The address.
        address: SecretBytes,
        /// `used`, or `rr` and a number, or anything.
        key: SecretBytes,
        /// The value.
        value: SecretBytes,
    },
    /// `lockedutxo`.
    LockedUtxo(OutPoint),
    /// `orderposnext`.
    OrderPosNext(i64),
    /// `flags`.
    Flags(WalletFlags),
    /// `version`: Core's `CLIENT_VERSION`.
    Version(i32),
    /// `bestblock`, which Core writes empty.
    BestBlock(Locator),
    /// `bestblock_nomerkle`.
    BestBlockNoMerkle(Locator),
}

/// An extended public key in a record. `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtKeyValue(pub ExtPubKey);

impl fmt::Debug for ExtKeyValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtKeyValue(<redacted>)")
    }
}

/// What a key and a value are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded {
    /// A record.
    Record(Record),
    /// A record of a type that is not read: legacy or inert. It is never written or removed here (WF-050).
    NotRead(RecordType),
    /// A record of a type Core does not know either.
    Unknown,
}

fn read_id(reader: &mut Reader<'_>) -> Result<DescriptorId, DeserializeError> {
    reader.array().map(DescriptorId)
}

fn read_pub_key(reader: &mut Reader<'_>) -> Result<PubKey, DecodeError> {
    let key = PubKey::unserialize(reader)?;
    if key.is_valid() {
        Ok(key)
    } else {
        Err(DecodeError::Rule("A public key is not one"))
    }
}

/// `str` of the value.
pub(crate) fn decode_string(value: &[u8]) -> Result<SecretBytes, DecodeError> {
    whole(value, |r| r.bytes()).map(SecretBytes::new)
}

impl Record {
    /// The type.
    pub fn record_type(&self) -> RecordType {
        match self {
            Self::WalletDescriptor { .. } => RecordType::WalletDescriptor,
            Self::DescriptorCache { .. } => RecordType::WalletDescriptorCache,
            Self::DescriptorLastHardened { .. } => RecordType::WalletDescriptorLhCache,
            Self::DescriptorKey { .. } => RecordType::WalletDescriptorKey,
            Self::DescriptorCryptedKey { .. } => RecordType::WalletDescriptorCryptedKey,
            Self::ActiveSpk { internal: true, .. } => RecordType::ActiveInternalSpk,
            Self::ActiveSpk { .. } => RecordType::ActiveExternalSpk,
            Self::MasterKey { .. } => RecordType::MasterKey,
            Self::Tx(_) => RecordType::Tx,
            Self::WtxVariant(_) => RecordType::WtxVariant,
            Self::Name { .. } => RecordType::Name,
            Self::Purpose { .. } => RecordType::Purpose,
            Self::DestData { .. } => RecordType::DestData,
            Self::LockedUtxo(_) => RecordType::LockedUtxo,
            Self::OrderPosNext(_) => RecordType::OrderPosNext,
            Self::Flags(_) => RecordType::Flags,
            Self::Version(_) => RecordType::Version,
            Self::BestBlock(_) => RecordType::BestBlock,
            Self::BestBlockNoMerkle(_) => RecordType::BestBlockNoMerkle,
        }
    }

    /// The key's bytes.
    pub fn key(&self) -> Vec<u8> {
        let name = self.record_type().name();
        match self {
            Self::WalletDescriptor { id, .. } => key_of(name, &[&id.0]),
            Self::DescriptorCache {
                id,
                key_index,
                derivation_index,
                ..
            } => match derivation_index {
                None => key_of(name, &[&id.0, &key_index.to_le_bytes()]),
                Some(index) => key_of(
                    name,
                    &[&id.0, &key_index.to_le_bytes(), &index.to_le_bytes()],
                ),
            },
            Self::DescriptorLastHardened { id, key_index, .. } => {
                key_of(name, &[&id.0, &key_index.to_le_bytes()])
            }
            Self::DescriptorKey { id, pub_key, .. }
            | Self::DescriptorCryptedKey { id, pub_key, .. } => {
                key_of(name, &[&id.0, &string(pub_key.as_bytes())])
            }
            Self::ActiveSpk { output_type, .. } => key_of(name, &[&[output_type.byte()]]),
            Self::MasterKey { id, .. } => key_of(name, &[&id.to_le_bytes()]),
            Self::Tx(tx) => key_of(name, &[&tx.txid().0]),
            Self::WtxVariant(tx) => variant_key(&tx.txid(), &tx.wtxid()),
            Self::Name { address, .. } | Self::Purpose { address, .. } => {
                key_of(name, &[&string(address.expose())])
            }
            Self::DestData { address, key, .. } => {
                key_of(name, &[&string(address.expose()), &string(key.expose())])
            }
            Self::LockedUtxo(point) => key_of(name, &[&point.txid.0, &point.index.to_le_bytes()]),
            Self::OrderPosNext(_)
            | Self::Flags(_)
            | Self::Version(_)
            | Self::BestBlock(_)
            | Self::BestBlockNoMerkle(_) => key_of(name, &[]),
        }
    }

    /// The value's bytes. `None` for an extended public key that has no encoding, which none that was decoded is.
    pub fn value(&self) -> Option<SecretBytes> {
        let plain = |bytes: Vec<u8>| Some(SecretBytes::new(bytes));
        match self {
            Self::WalletDescriptor { value, .. } => plain(value.encode()),
            Self::DescriptorCache { xpub, .. } | Self::DescriptorLastHardened { xpub, .. } => {
                plain(string(&xpub.0.encode()?))
            }
            Self::DescriptorKey { value, .. } => Some(value.encode()),
            Self::DescriptorCryptedKey { secret, .. } => plain(string(secret.expose())),
            Self::ActiveSpk { id, .. } => plain(id.0.to_vec()),
            Self::MasterKey { value, .. } => Some(value.encode()),
            Self::Tx(tx) => plain(tx.encode()),
            Self::WtxVariant(tx) => plain(tx.to_bytes()),
            Self::Name { label: text, .. } | Self::Purpose { purpose: text, .. } => {
                plain(string(text.expose()))
            }
            Self::DestData { value, .. } => plain(string(value.expose())),
            Self::LockedUtxo(_) => plain(vec![b'1']),
            Self::OrderPosNext(value) => plain(value.to_le_bytes().to_vec()),
            Self::Flags(flags) => plain(flags.bits().to_le_bytes().to_vec()),
            Self::Version(value) => plain(value.to_le_bytes().to_vec()),
            Self::BestBlock(locator) | Self::BestBlockNoMerkle(locator) => plain(locator.encode()),
        }
    }

    /// The record of a key and a value, both read to their ends. The rules that hold within one record are checked: a
    /// valid public key, the hash of a private key and that the key is the public one's (WF-060), the identifiers in
    /// a transaction's key, an extended key (WF-056), an address type up to 3 (WF-061), no unknown mandatory flag
    /// (WF-121). A `lockedutxo` value is not read, as in Core: it is written as `1` again.
    pub fn decode(key: &[u8], value: &[u8]) -> Result<Decoded, DecodeError> {
        let Some((kind, rest)) = RecordType::of_key(key) else {
            return Ok(Decoded::Unknown);
        };
        let record = match kind {
            RecordType::WalletDescriptor => Self::WalletDescriptor {
                id: whole(rest, read_id)?,
                value: WalletDescriptor::decode(value)?,
            },
            RecordType::WalletDescriptorCache => {
                let (id, key_index, derivation_index) = whole(rest, read_cache_key)?;
                Self::DescriptorCache {
                    id,
                    key_index,
                    derivation_index,
                    xpub: ExtKeyValue(decode_xpub(value)?),
                }
            }
            RecordType::WalletDescriptorLhCache => {
                let (id, key_index) =
                    whole(rest, |r| Ok::<_, DeserializeError>((read_id(r)?, r.u32()?)))?;
                Self::DescriptorLastHardened {
                    id,
                    key_index,
                    xpub: ExtKeyValue(decode_xpub(value)?),
                }
            }
            RecordType::WalletDescriptorKey => {
                let (id, pub_key) = whole(rest, read_key_key)?;
                let value = DescriptorKey::decode(value)?;
                if key_pair_hash(&pub_key, value.der.expose()) != value.hash {
                    return Err(DecodeError::Rule(
                        "Error reading wallet database: descriptor unencrypted key CPubKey/CPrivKey corrupt",
                    ));
                }
                let key = Key::load_unchecked(value.der.expose(), &pub_key).ok_or(
                    DecodeError::Rule(
                        "Error reading wallet database: descriptor unencrypted key CPrivKey corrupt",
                    ),
                )?;
                check_pair(&key, &pub_key)?;
                Self::DescriptorKey { id, pub_key, value }
            }
            RecordType::WalletDescriptorCryptedKey => {
                let (id, pub_key) = whole(rest, read_key_key)?;
                Self::DescriptorCryptedKey {
                    id,
                    pub_key,
                    secret: decode_string(value)?,
                }
            }
            RecordType::ActiveExternalSpk | RecordType::ActiveInternalSpk => Self::ActiveSpk {
                internal: kind == RecordType::ActiveInternalSpk,
                output_type: OutputType::from_byte(whole(rest, |r| r.u8())?)
                    .ok_or(DecodeError::Rule(UNKNOWN_OUTPUT_TYPE))?,
                id: whole(value, read_id)?,
            },
            RecordType::MasterKey => Self::MasterKey {
                id: whole(rest, |r| r.u32())?,
                value: MasterKey::decode(value)?,
            },
            RecordType::Tx => {
                let txid = whole(rest, |r| r.array().map(Txid))?;
                let tx = WalletTx::decode(value)?;
                if tx.txid() != txid {
                    return Err(DecodeError::Rule(TX_KEY));
                }
                Self::Tx(Box::new(tx))
            }
            RecordType::WtxVariant => {
                let (txid, wtxid) = whole(rest, |r| {
                    Ok::<_, DeserializeError>((Txid(r.array()?), Wtxid(r.array()?)))
                })?;
                let tx = whole(value, |r| Transaction::unserialize(r, true))?;
                if tx.txid() != txid {
                    return Err(DecodeError::Rule(VARIANT_TXID));
                }
                if tx.wtxid() != wtxid {
                    return Err(DecodeError::Rule(VARIANT_WTXID));
                }
                Self::WtxVariant(tx)
            }
            RecordType::Name => Self::Name {
                address: decode_string(rest)?,
                label: decode_string(value)?,
            },
            RecordType::Purpose => Self::Purpose {
                address: decode_string(rest)?,
                purpose: decode_string(value)?,
            },
            RecordType::DestData => {
                let (address, key) = whole(rest, |r| {
                    Ok::<_, DeserializeError>((r.bytes()?, r.bytes()?))
                })?;
                Self::DestData {
                    address: SecretBytes::new(address),
                    key: SecretBytes::new(key),
                    value: decode_string(value)?,
                }
            }
            RecordType::LockedUtxo => Self::LockedUtxo(whole(rest, read_out_point)?),
            RecordType::OrderPosNext => {
                whole(rest, no_fields)?;
                Self::OrderPosNext(whole(value, |r| r.i64())?)
            }
            RecordType::Flags => {
                whole(rest, no_fields)?;
                Self::Flags(
                    WalletFlags::load(whole(value, read_u64)?)
                        .map_err(|UnknownMandatoryFlag| DecodeError::Rule(UNKNOWN_FLAGS))?,
                )
            }
            RecordType::Version => {
                whole(rest, no_fields)?;
                Self::Version(whole(value, read_i32)?)
            }
            RecordType::BestBlock => {
                whole(rest, no_fields)?;
                Self::BestBlock(Locator::decode(value)?)
            }
            RecordType::BestBlockNoMerkle => {
                whole(rest, no_fields)?;
                Self::BestBlockNoMerkle(Locator::decode(value)?)
            }
            kind => return Ok(Decoded::NotRead(kind)),
        };
        Ok(Decoded::Record(record))
    }
}

pub(crate) const UNKNOWN_FLAGS: &str =
    "Error reading wallet database: Unknown non-tolerable wallet flags found";
pub(crate) const UNKNOWN_OUTPUT_TYPE: &str = "A descriptor is active for an unknown output type";
pub(crate) const TX_KEY: &str = "tx record key is not the hash of its transaction";
pub(crate) const VARIANT_TXID: &str = "Corrupted witness variant, tx hash differs";
pub(crate) const VARIANT_WTXID: &str = "witness variant key is not the hash of its transaction";

/// That a private key is the one of its public key (WF-060). Core does not look (`core:src/wallet/walletdb.cpp:873`).
pub(crate) fn check_pair(key: &Key, pub_key: &PubKey) -> Result<(), DecodeError> {
    if key.pub_key() == *pub_key {
        Ok(())
    } else {
        Err(DecodeError::Rule(
            "Error reading wallet database: descriptor unencrypted key does not belong to its public key",
        ))
    }
}

fn no_fields(_: &mut Reader<'_>) -> Result<(), DeserializeError> {
    Ok(())
}

/// The fields of a `walletdescriptorcache` key. With fewer than four bytes after the key's position Core takes it for
/// a parent's, and the bytes are lost; here they are trailing ones.
pub(crate) fn read_cache_key(
    reader: &mut Reader<'_>,
) -> Result<(DescriptorId, u32, Option<u32>), DeserializeError> {
    let id = read_id(reader)?;
    let key_index = reader.u32()?;
    let derivation = if reader.remaining() < 4 {
        None
    } else {
        Some(reader.u32()?)
    };
    Ok((id, key_index, derivation))
}

fn read_key_key(reader: &mut Reader<'_>) -> Result<(DescriptorId, PubKey), DecodeError> {
    Ok((read_id(reader)?, read_pub_key(reader)?))
}

pub(crate) fn read_out_point(reader: &mut Reader<'_>) -> Result<OutPoint, DeserializeError> {
    Ok(OutPoint {
        txid: Txid(reader.array()?),
        index: reader.u32()?,
    })
}

/// The key of a `wtxvariant` record.
pub(crate) fn variant_key(txid: &Txid, wtxid: &Wtxid) -> Vec<u8> {
    key_of(RecordType::WtxVariant.name(), &[&txid.0, &wtxid.0])
}

/// What the keys of a transaction's variants begin with.
pub(crate) fn variant_prefix(txid: &Txid) -> Vec<u8> {
    key_of(RecordType::WtxVariant.name(), &[&txid.0])
}

#[cfg(test)]
mod tests;
