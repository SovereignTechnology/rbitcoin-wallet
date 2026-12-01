//! The types of single fields.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rbw_keys::ExtPubKey;
use rbw_keys::bip32::EXTKEY_WITH_VERSION_SIZE;
use rbw_keys::taproot::{CONTROL_MAX_NODE_COUNT, LEAF_MASK};
use rbw_keys::taproot_builder::{TaprootBuilder, TreeLeaf};

/// `Debug` as the type's name and `<redacted>`.
macro_rules! redacted_debug {
    ($($ty:ty => $name:literal),* $(,)?) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!($name, "(<redacted>)"))
            }
        }
    )*};
}
pub(crate) use redacted_debug;

/// The versions of a PSBT. Core keeps the number and asserts that it is 0 or 2 (`core:src/psbt.h:345`,
/// `core:src/psbt.cpp:23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PsbtVersion {
    /// BIP174: the global map has the unsigned transaction.
    V0,
    /// BIP370: each input and output has its part of the transaction. What Core makes when it is not told.
    V2,
}

impl PsbtVersion {
    /// The version with a number.
    pub fn from_number(number: u32) -> Option<Self> {
        match number {
            0 => Some(Self::V0),
            2 => Some(Self::V2),
            _ => None,
        }
    }

    /// The number.
    pub fn number(self) -> u32 {
        match self {
            Self::V0 => 0,
            Self::V2 => 2,
        }
    }
}

/// The records this version of Core does not know, by key. The key has the type byte or bytes and is never empty in a
/// PSBT that was read; an empty one put here would be written as the end of the map.
pub type UnknownRecords = BTreeMap<Vec<u8>, Vec<u8>>;

/// The proprietary records of a map.
pub type ProprietaryRecords = BTreeSet<PsbtProprietary>;

/// A proprietary record: `PSBTProprietary` (`core:src/psbt.h:99-113`). Ordered and compared by its key alone, as Core's.
#[derive(Clone, Default)]
pub struct PsbtProprietary {
    /// The number after the identifier.
    pub subtype: u64,
    /// The identifier.
    pub identifier: Vec<u8>,
    /// The whole key, with the type byte, the identifier and the subtype. This is what is written.
    pub key: Vec<u8>,
    /// The value.
    pub value: Vec<u8>,
}

impl PartialEq for PsbtProprietary {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for PsbtProprietary {}

impl Ord for PsbtProprietary {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key.cmp(&other.key)
    }
}

impl PartialOrd for PsbtProprietary {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// An extended public key of the global map, in the order Core's set has: by key and chain code, without version, depth,
/// parent and child number (`core:src/pubkey.h:359-367`). Two that differ in those alone are one in a set.
#[derive(Clone)]
pub struct GlobalXpub(ExtPubKey);

impl GlobalXpub {
    /// Wraps the key. `None` for a key that has no serialization: one that is not compressed, where Core asserts.
    pub fn new(key: ExtPubKey) -> Option<Self> {
        key.encode_with_version()?;
        Some(Self(key))
    }

    /// The key.
    pub fn key(&self) -> &ExtPubKey {
        &self.0
    }

    /// The 78 bytes that are in the record's key. `None` is not reached: [`GlobalXpub::new`] has tried.
    pub(crate) fn encode(&self) -> Option<[u8; EXTKEY_WITH_VERSION_SIZE]> {
        self.0.encode_with_version()
    }
}

impl PartialEq for GlobalXpub {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for GlobalXpub {}

impl Ord for GlobalXpub {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.compare(&other.0)
    }
}

impl PartialOrd for GlobalXpub {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// `PSBT_GLOBAL_TX_MODIFIABLE`: eight flags, of which BIP370 defines three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxModifiable(pub u8);

impl TxModifiable {
    /// Bit 0: inputs may be added and removed.
    pub const INPUTS: u8 = 1;
    /// Bit 1: outputs may be added and removed.
    pub const OUTPUTS: u8 = 1 << 1;
    /// Bit 2: there is a signature with `SIGHASH_SINGLE`.
    pub const SIGHASH_SINGLE: u8 = 1 << 2;

    /// Whether all bits of `flags` are set.
    pub fn has(self, flags: u8) -> bool {
        self.0 & flags == flags
    }

    /// How `Merge` combines two (`core:src/psbt.cpp:58-69`): each flag only if both have it, but `SIGHASH_SINGLE` if one
    /// of them has.
    pub(crate) fn merged(self, other: Self) -> Self {
        Self((self.0 & other.0) | ((self.0 | other.0) & Self::SIGHASH_SINGLE))
    }
}

/// The script tree of an output, `m_tap_tree`: leaves in depth-first order, or none. Core asserts that they are a whole
/// tree when it uses them (`core:src/psbt.cpp:495`); here nothing else is a `TapTree`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct TapTree(Vec<TreeLeaf>);

impl TapTree {
    /// A tree of these leaves, each with its depth and version. `None` when a leaf is deeper than 128 or has a version with
    /// the parity bit, and when the leaves are not a whole tree.
    pub fn new(leaves: Vec<TreeLeaf>) -> Option<Self> {
        let depths = leaves.iter().map(|(depth, _, _)| usize::from(*depth));
        let valid = TaprootBuilder::valid_depths(depths)
            && leaves
                .iter()
                .all(|(_, version, _)| version & !LEAF_MASK == 0);
        valid.then_some(Self(leaves))
    }

    /// The leaves.
    pub fn leaves(&self) -> &[TreeLeaf] {
        &self.0
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The builder Core makes of the leaves (`core:src/psbt.cpp:490-495`).
    pub(crate) fn builder(&self) -> TaprootBuilder {
        let mut builder = TaprootBuilder::new();
        for (depth, version, script) in &self.0 {
            builder.add(usize::from(*depth), &script.0, *version, true);
        }
        builder
    }
}

// The depth of a leaf is one byte.
const _: () = assert!(CONTROL_MAX_NODE_COUNT < 256);

impl fmt::Debug for TapTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TapTree({} leaves, <redacted>)", self.0.len())
    }
}

redacted_debug! {
    PsbtProprietary => "PsbtProprietary",
    GlobalXpub => "GlobalXpub",
}

/// `map.insert(other.begin(), other.end())`: takes what is missing and keeps what is there.
pub(crate) fn insert_missing<K: Ord + Clone, V: Clone>(
    map: &mut BTreeMap<K, V>,
    other: &BTreeMap<K, V>,
) {
    for (key, value) in other {
        if !map.contains_key(key) {
            map.insert(key.clone(), value.clone());
        }
    }
}

/// The same for proprietary records, which are compared by their keys.
pub(crate) fn insert_missing_proprietary(set: &mut ProprietaryRecords, other: &ProprietaryRecords) {
    for record in other {
        if !set.contains(record) {
            set.insert(record.clone());
        }
    }
}
