//! `DescriptorCache` (`core:src/script/descriptor.h:26-89`, `core:src/script/descriptor.cpp:3033-3129`): the extended public
//! keys a wallet keeps, so that it can derive its scripts without private keys.

use std::collections::BTreeMap;

use rbw_keys::ExtPubKey;

use crate::redacted_debug;

/// `ExtPubKeyMap` (`core:src/script/descriptor.h:26`): extended public keys by key expression or by position. Core's has no
/// order; this one's is that of the numbers.
pub type ExtPubKeyMap = BTreeMap<u32, ExtPubKey>;

/// Two caches have different keys in the same place. Core throws a `std::runtime_error` with the text of
/// [`CacheMismatch::message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheMismatch {
    /// Of the keys before the last step.
    Parent,
    /// Of the keys at a position.
    Derived,
    /// Of the keys after the last hardened step.
    LastHardened,
}

impl CacheMismatch {
    /// The texts of `core:src/script/descriptor.cpp:3082`, `:3094` and `:3106`. The function's name is in them (`__func__`).
    pub fn message(self) -> &'static str {
        match self {
            Self::Parent => {
                "MergeAndDiff: New cached parent xpub does not match already cached parent xpub"
            }
            Self::Derived => {
                "MergeAndDiff: New cached derived xpub does not match already cached derived xpub"
            }
            Self::LastHardened => {
                "MergeAndDiff: New cached last hardened xpub does not match already cached last hardened xpub"
            }
        }
    }
}

impl std::fmt::Display for CacheMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for CacheMismatch {}

/// The cache of one descriptor. Keys are found by the number of their key expression, from 0 in the order of the text.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct DescriptorCache {
    derived: BTreeMap<u32, ExtPubKeyMap>,
    parents: ExtPubKeyMap,
    last_hardened: ExtPubKeyMap,
}

impl DescriptorCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// `CacheParentExtPubKey` (`core:src/script/descriptor.cpp:3033-3036`). Replaces what was there.
    pub fn cache_parent(&mut self, key_index: u32, key: ExtPubKey) {
        self.parents.insert(key_index, key);
    }

    /// `GetCachedParentExtPubKey` (`core:src/script/descriptor.cpp:3049-3055`).
    pub fn parent(&self, key_index: u32) -> Option<&ExtPubKey> {
        self.parents.get(&key_index)
    }

    /// `CacheDerivedExtPubKey` (`core:src/script/descriptor.cpp:3038-3042`). Replaces what was there.
    pub fn cache_derived(&mut self, key_index: u32, position: u32, key: ExtPubKey) {
        self.derived
            .entry(key_index)
            .or_default()
            .insert(position, key);
    }

    /// `GetCachedDerivedExtPubKey` (`core:src/script/descriptor.cpp:3057-3065`).
    pub fn derived(&self, key_index: u32, position: u32) -> Option<&ExtPubKey> {
        self.derived.get(&key_index)?.get(&position)
    }

    /// `CacheLastHardenedExtPubKey` (`core:src/script/descriptor.cpp:3044-3047`). Replaces what was there.
    pub fn cache_last_hardened(&mut self, key_index: u32, key: ExtPubKey) {
        self.last_hardened.insert(key_index, key);
    }

    /// `GetCachedLastHardenedExtPubKey` (`core:src/script/descriptor.cpp:3067-3073`).
    pub fn last_hardened(&self, key_index: u32) -> Option<&ExtPubKey> {
        self.last_hardened.get(&key_index)
    }

    /// `GetCachedParentExtPubKeys` (`core:src/script/descriptor.cpp:3116-3119`).
    pub fn parents(&self) -> &ExtPubKeyMap {
        &self.parents
    }

    /// `GetCachedDerivedExtPubKeys` (`core:src/script/descriptor.cpp:3121-3124`).
    pub fn all_derived(&self) -> &BTreeMap<u32, ExtPubKeyMap> {
        &self.derived
    }

    /// `GetCachedLastHardenedExtPubKeys` (`core:src/script/descriptor.cpp:3126-3129`).
    pub fn all_last_hardened(&self) -> &ExtPubKeyMap {
        &self.last_hardened
    }

    /// `MergeAndDiff` (`core:src/script/descriptor.cpp:3075-3114`): adds what is in another cache, and answers what was new.
    ///
    /// On a mismatch what was added before it stays, as in Core. Core goes through the keys in no particular order, so
    /// which ones that are may differ.
    pub fn merge_and_diff(&mut self, other: &Self) -> Result<Self, CacheMismatch> {
        let mut diff = Self::new();
        for (&key_index, key) in &other.parents {
            match self.parent(key_index) {
                Some(known) if known != key => return Err(CacheMismatch::Parent),
                Some(_) => {}
                None => {
                    self.cache_parent(key_index, key.clone());
                    diff.cache_parent(key_index, key.clone());
                }
            }
        }
        for (&key_index, keys) in &other.derived {
            for (&position, key) in keys {
                match self.derived(key_index, position) {
                    Some(known) if known != key => return Err(CacheMismatch::Derived),
                    Some(_) => {}
                    None => {
                        self.cache_derived(key_index, position, key.clone());
                        diff.cache_derived(key_index, position, key.clone());
                    }
                }
            }
        }
        for (&key_index, key) in &other.last_hardened {
            match self.last_hardened(key_index) {
                Some(known) if known != key => return Err(CacheMismatch::LastHardened),
                Some(_) => {}
                None => {
                    self.cache_last_hardened(key_index, key.clone());
                    diff.cache_last_hardened(key_index, key.clone());
                }
            }
        }
        Ok(diff)
    }
}

redacted_debug! {
    DescriptorCache => "DescriptorCache",
}
