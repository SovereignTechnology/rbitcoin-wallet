//! What a script needs to be solved or signed: `SigningProvider` and its kinds
//! (`core:src/script/signingprovider.h:166-349`, `core:src/script/signingprovider.cpp`).

use std::collections::BTreeMap;

use rbw_keys::bip32::KeyOriginInfo;
use rbw_keys::{Destination, Key, KeyId, PubKey, Script, XOnlyPubKey, extract_destination};

use crate::redacted_debug;
use crate::taproot::{TaprootBuilder, TaprootSpendData};

/// `CScriptID` (`core:src/script/script.h:595-602`): the HASH160 of a script. Compared by its bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScriptId(pub [u8; 20]);

impl ScriptId {
    /// The identifier of a script.
    pub fn of(script: &Script) -> Self {
        Self(script.id())
    }
}

/// A source of scripts and keys: `SigningProvider` (`core:src/script/signingprovider.h:167-208`). Each function answers
/// nothing unless it is written.
///
/// The three functions for MuSig2 secret nonces (`core:src/script/signingprovider.h:181-183`) are not here.
pub trait SigningProvider {
    /// `GetCScript`.
    fn get_cscript(&self, _id: &ScriptId) -> Option<Script> {
        None
    }

    /// `HaveCScript`. Not the same as [`SigningProvider::get_cscript`]: only one of Core's kinds writes it.
    fn have_cscript(&self, _id: &ScriptId) -> bool {
        false
    }

    /// `GetPubKey`.
    fn get_pub_key(&self, _id: &KeyId) -> Option<PubKey> {
        None
    }

    /// `GetKey`.
    fn get_key(&self, _id: &KeyId) -> Option<Key> {
        None
    }

    /// `HaveKey`. Not the same as [`SigningProvider::get_key`]: Core's hiding and multiple kinds do not write it.
    fn have_key(&self, _id: &KeyId) -> bool {
        false
    }

    /// `GetKeyOrigin`.
    fn get_key_origin(&self, _id: &KeyId) -> Option<KeyOriginInfo> {
        None
    }

    /// `GetTaprootSpendData`.
    fn get_taproot_spend_data(&self, _output_key: &XOnlyPubKey) -> Option<TaprootSpendData> {
        None
    }

    /// `GetTaprootBuilder`.
    fn get_taproot_builder(&self, _output_key: &XOnlyPubKey) -> Option<TaprootBuilder> {
        None
    }

    /// `GetMuSig2ParticipantPubkeys`: the keys an aggregate key is made of; none when that is not known.
    fn get_musig2_participant_pub_keys(&self, _aggregate: &PubKey) -> Vec<PubKey> {
        Vec::new()
    }

    /// `GetAllMuSig2ParticipantPubkeys`.
    fn get_all_musig2_participant_pub_keys(&self) -> BTreeMap<PubKey, Vec<PubKey>> {
        BTreeMap::new()
    }

    /// `GetKeyByXOnly` (`core:src/script/signingprovider.h:185-191`).
    fn get_key_by_x_only(&self, key: &XOnlyPubKey) -> Option<Key> {
        key.key_ids().iter().find_map(|id| self.get_key(id))
    }

    /// `GetPubKeyByXOnly` (`core:src/script/signingprovider.h:193-199`).
    fn get_pub_key_by_x_only(&self, key: &XOnlyPubKey) -> Option<PubKey> {
        key.key_ids().iter().find_map(|id| self.get_pub_key(id))
    }

    /// `GetKeyOriginByXOnly` (`core:src/script/signingprovider.h:201-207`).
    fn get_key_origin_by_x_only(&self, key: &XOnlyPubKey) -> Option<KeyOriginInfo> {
        key.key_ids().iter().find_map(|id| self.get_key_origin(id))
    }
}

/// `DUMMY_SIGNING_PROVIDER` (`core:src/script/signingprovider.cpp:18`): knows nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct DummySigningProvider;

impl SigningProvider for DummySigningProvider {}

/// Another provider without its private keys or its key origins: `HidingSigningProvider`
/// (`core:src/script/signingprovider.h:212-232`, `core:src/script/signingprovider.cpp:31-70`).
pub struct HidingSigningProvider<'a> {
    provider: &'a dyn SigningProvider,
    hide_secret: bool,
    hide_origin: bool,
}

impl<'a> HidingSigningProvider<'a> {
    /// Hides the private keys, the origins and with them the participants of an aggregate key, or both.
    pub fn new(provider: &'a dyn SigningProvider, hide_secret: bool, hide_origin: bool) -> Self {
        Self {
            provider,
            hide_secret,
            hide_origin,
        }
    }
}

impl SigningProvider for HidingSigningProvider<'_> {
    fn get_cscript(&self, id: &ScriptId) -> Option<Script> {
        self.provider.get_cscript(id)
    }

    fn get_pub_key(&self, id: &KeyId) -> Option<PubKey> {
        self.provider.get_pub_key(id)
    }

    fn get_key(&self, id: &KeyId) -> Option<Key> {
        if self.hide_secret {
            return None;
        }
        self.provider.get_key(id)
    }

    fn get_key_origin(&self, id: &KeyId) -> Option<KeyOriginInfo> {
        if self.hide_origin {
            return None;
        }
        self.provider.get_key_origin(id)
    }

    fn get_taproot_spend_data(&self, output_key: &XOnlyPubKey) -> Option<TaprootSpendData> {
        self.provider.get_taproot_spend_data(output_key)
    }

    fn get_taproot_builder(&self, output_key: &XOnlyPubKey) -> Option<TaprootBuilder> {
        self.provider.get_taproot_builder(output_key)
    }

    fn get_musig2_participant_pub_keys(&self, aggregate: &PubKey) -> Vec<PubKey> {
        if self.hide_origin {
            return Vec::new();
        }
        self.provider.get_musig2_participant_pub_keys(aggregate)
    }

    /// Core does not hide these (`core:src/script/signingprovider.cpp:67-70`).
    fn get_all_musig2_participant_pub_keys(&self) -> BTreeMap<PubKey, Vec<PubKey>> {
        self.provider.get_all_musig2_participant_pub_keys()
    }
}

/// Scripts and keys in maps: `FlatSigningProvider` (`core:src/script/signingprovider.h:234-258`).
#[derive(Clone, Default)]
pub struct FlatSigningProvider {
    /// Scripts by `CScriptID`.
    pub scripts: BTreeMap<ScriptId, Script>,
    /// Public keys.
    pub pub_keys: BTreeMap<KeyId, PubKey>,
    /// Public keys with their origins.
    pub origins: BTreeMap<KeyId, (PubKey, KeyOriginInfo)>,
    /// Private keys.
    pub keys: BTreeMap<KeyId, Key>,
    /// Taproot trees by output key.
    pub tr_trees: BTreeMap<XOnlyPubKey, TaprootBuilder>,
    /// The keys each MuSig2 aggregate key is made of.
    pub aggregate_pub_keys: BTreeMap<PubKey, Vec<PubKey>>,
}

/// `std::map::merge`: what is there already stays.
fn merge_map<K: Ord, V>(into: &mut BTreeMap<K, V>, from: BTreeMap<K, V>) {
    for (key, value) in from {
        into.entry(key).or_insert(value);
    }
}

impl FlatSigningProvider {
    /// An empty one.
    pub fn new() -> Self {
        Self::default()
    }

    /// `Merge` (`core:src/script/signingprovider.cpp:150-161`): adds another one. What is there already stays.
    pub fn merge(&mut self, other: Self) -> &mut Self {
        merge_map(&mut self.scripts, other.scripts);
        merge_map(&mut self.pub_keys, other.pub_keys);
        merge_map(&mut self.keys, other.keys);
        merge_map(&mut self.origins, other.origins);
        merge_map(&mut self.tr_trees, other.tr_trees);
        merge_map(&mut self.aggregate_pub_keys, other.aggregate_pub_keys);
        self
    }
}

impl SigningProvider for FlatSigningProvider {
    fn get_cscript(&self, id: &ScriptId) -> Option<Script> {
        self.scripts.get(id).cloned()
    }

    fn get_pub_key(&self, id: &KeyId) -> Option<PubKey> {
        self.pub_keys.get(id).copied()
    }

    fn get_key(&self, id: &KeyId) -> Option<Key> {
        self.keys.get(id).cloned()
    }

    fn have_key(&self, id: &KeyId) -> bool {
        self.keys.contains_key(id)
    }

    fn get_key_origin(&self, id: &KeyId) -> Option<KeyOriginInfo> {
        self.origins.get(id).map(|(_key, origin)| origin.clone())
    }

    fn get_taproot_spend_data(&self, output_key: &XOnlyPubKey) -> Option<TaprootSpendData> {
        self.tr_trees.get(output_key)?.spend_data()
    }

    fn get_taproot_builder(&self, output_key: &XOnlyPubKey) -> Option<TaprootBuilder> {
        self.tr_trees.get(output_key).cloned()
    }

    fn get_musig2_participant_pub_keys(&self, aggregate: &PubKey) -> Vec<PubKey> {
        self.aggregate_pub_keys
            .get(aggregate)
            .cloned()
            .unwrap_or_default()
    }

    fn get_all_musig2_participant_pub_keys(&self) -> BTreeMap<PubKey, Vec<PubKey>> {
        self.aggregate_pub_keys.clone()
    }
}

/// Several providers, asked in order: `MultiSigningProvider` (`core:src/script/signingprovider.h:337-349`,
/// `core:src/script/signingprovider.cpp:304-356`). Core's does not ask for the participants of aggregate keys.
#[derive(Default)]
pub struct MultiSigningProvider {
    providers: Vec<Box<dyn SigningProvider>>,
}

impl MultiSigningProvider {
    /// One without providers.
    pub fn new() -> Self {
        Self::default()
    }

    /// `AddProvider`.
    pub fn add_provider(&mut self, provider: Box<dyn SigningProvider>) {
        self.providers.push(provider);
    }

    fn first<T>(&self, ask: impl Fn(&dyn SigningProvider) -> Option<T>) -> Option<T> {
        self.providers
            .iter()
            .find_map(|provider| ask(provider.as_ref()))
    }
}

impl SigningProvider for MultiSigningProvider {
    fn get_cscript(&self, id: &ScriptId) -> Option<Script> {
        self.first(|provider| provider.get_cscript(id))
    }

    fn get_pub_key(&self, id: &KeyId) -> Option<PubKey> {
        self.first(|provider| provider.get_pub_key(id))
    }

    fn get_key(&self, id: &KeyId) -> Option<Key> {
        self.first(|provider| provider.get_key(id))
    }

    fn get_key_origin(&self, id: &KeyId) -> Option<KeyOriginInfo> {
        self.first(|provider| provider.get_key_origin(id))
    }

    fn get_taproot_spend_data(&self, output_key: &XOnlyPubKey) -> Option<TaprootSpendData> {
        self.first(|provider| provider.get_taproot_spend_data(output_key))
    }

    fn get_taproot_builder(&self, output_key: &XOnlyPubKey) -> Option<TaprootBuilder> {
        self.first(|provider| provider.get_taproot_builder(output_key))
    }
}

/// `GetKeyForDestination` (`core:src/script/signingprovider.cpp:271-302`): the key of a P2PKH, P2WPKH, P2SH-P2WPKH or P2TR
/// destination. `None` where Core answers the null identifier: for other kinds, for a script that is not known or is not
/// P2WPKH, and for a taproot output with scripts or with a key that is not known.
pub fn key_for_destination(
    store: &dyn SigningProvider,
    destination: &Destination,
) -> Option<KeyId> {
    match destination {
        Destination::PubKeyHash(hash) | Destination::WitnessV0KeyHash(hash) => Some(KeyId(*hash)),
        Destination::ScriptHash(hash) => {
            match extract_destination(&store.get_cscript(&ScriptId(*hash))?) {
                (true, Destination::WitnessV0KeyHash(hash)) => Some(KeyId(hash)),
                _ => None,
            }
        }
        Destination::WitnessV1Taproot(output_key) => {
            let spend_data = store.get_taproot_spend_data(output_key)?;
            if spend_data.internal_key.is_null() || spend_data.merkle_root != [0; 32] {
                return None;
            }
            store
                .get_pub_key_by_x_only(&spend_data.internal_key)
                .map(|key| key.id())
        }
        _ => None,
    }
}

redacted_debug! {
    ScriptId => "ScriptId",
    HidingSigningProvider<'_> => "HidingSigningProvider",
    FlatSigningProvider => "FlatSigningProvider",
    MultiSigningProvider => "MultiSigningProvider",
}
