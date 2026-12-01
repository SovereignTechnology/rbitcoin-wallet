//! Key expressions: the `PubkeyProvider` classes of `core:src/script/descriptor.cpp:177-852`.

use rbw_coreutil::hex_str;
use rbw_keys::bip32::{HARDENED_FLAG, KeyOriginInfo};
use rbw_keys::key_io::{encode_ext_key, encode_ext_pub_key, encode_secret};
use rbw_keys::keypath::{format_hd_keypath, has_hardened_derivation};
use rbw_keys::musig::{aggregate_pub_keys, synthetic_ext_pub_key};
use rbw_keys::{AddressParams, ExtKey, ExtPubKey, Key, PubKey, XOnlyPubKey};

use crate::cache::DescriptorCache;
use crate::signing_provider::{DummySigningProvider, FlatSigningProvider, SigningProvider};
use crate::text::Text;

/// `PubkeyProvider::StringType` (`core:src/script/descriptor.cpp:204-208`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyTextType {
    /// Hardened steps as they were written.
    Public,
    /// Hardened steps always with `h`.
    Canonical,
    /// Hardened steps always with `'`. What is hashed into a database id, so it must never change.
    Compat,
}

/// `DetermineApostropheUse` (`core:src/script/descriptor.cpp:254-271`).
fn use_apostrophe(kind: KeyTextType, normalized: bool, public_apostrophe: bool) -> bool {
    match kind {
        KeyTextType::Compat => true,
        KeyTextType::Canonical => false,
        KeyTextType::Public => !normalized && public_apostrophe,
    }
}

/// `DeriveType` (`core:src/script/descriptor.cpp:417-421`): what is at the end of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeriveType {
    /// Nothing.
    Fixed,
    /// `/*`
    Unhardened,
    /// `/*h` or `/*'`
    Hardened,
}

/// Where a provider reads and writes extended public keys. Core passes both as pointers.
pub(crate) struct Caches<'a> {
    pub(crate) read: Option<&'a DescriptorCache>,
    pub(crate) write: Option<&'a mut DescriptorCache>,
}

/// One key expression of a descriptor.
#[derive(Clone)]
pub(crate) enum KeyExpr {
    Origin(OriginKey),
    Const(ConstKey),
    Bip32(Bip32Key),
    MuSig(MuSigKey),
}

/// `OriginPubkeyProvider` (`core:src/script/descriptor.cpp:274-350`): `[fingerprint/path]` before another one.
#[derive(Clone)]
pub(crate) struct OriginKey {
    pub(crate) expr_index: u32,
    pub(crate) origin: KeyOriginInfo,
    pub(crate) provider: Box<KeyExpr>,
    pub(crate) apostrophe: bool,
}

/// `ConstPubkeyProvider` (`core:src/script/descriptor.cpp:353-415`): one key.
#[derive(Clone)]
pub(crate) struct ConstKey {
    pub(crate) expr_index: u32,
    pub(crate) pub_key: PubKey,
    pub(crate) x_only: bool,
}

/// `BIP32PubkeyProvider` (`core:src/script/descriptor.cpp:424-635`): an extended key and a path.
#[derive(Clone)]
pub(crate) struct Bip32Key {
    pub(crate) expr_index: u32,
    pub(crate) root: ExtPubKey,
    pub(crate) path: Vec<u32>,
    pub(crate) derive: DeriveType,
    pub(crate) apostrophe: bool,
}

/// `MuSigPubkeyProvider` (`core:src/script/descriptor.cpp:638-852`): an aggregate key, and a path from it.
///
/// Core computes the aggregate once and keeps it. Here it is computed each time: libsecp256k1's work is small, and a
/// value that changes behind a shared reference is not needed.
#[derive(Clone)]
pub(crate) struct MuSigKey {
    pub(crate) expr_index: u32,
    pub(crate) participants: Vec<KeyExpr>,
    pub(crate) path: Vec<u32>,
    pub(crate) derive: DeriveType,
}

impl KeyExpr {
    /// `m_expr_index` (`core:src/script/descriptor.cpp:185`): the number of this expression in the descriptor.
    pub(crate) fn expr_index(&self) -> u32 {
        match self {
            Self::Origin(key) => key.expr_index,
            Self::Const(key) => key.expr_index,
            Self::Bip32(key) => key.expr_index,
            Self::MuSig(key) => key.expr_index,
        }
    }

    /// `GetPubKey`: the key at a position, put into `out` with its origin.
    pub(crate) fn pub_key(
        &self,
        position: u32,
        arg: &dyn SigningProvider,
        out: &mut FlatSigningProvider,
        caches: &mut Caches<'_>,
    ) -> Option<PubKey> {
        match self {
            Self::Origin(key) => key.pub_key(position, arg, out, caches),
            Self::Const(key) => Some(key.pub_key(out)),
            Self::Bip32(key) => key.pub_key(position, arg, out, caches),
            Self::MuSig(key) => key.pub_key(position, arg, out, caches),
        }
    }

    /// `IsRange`.
    pub(crate) fn is_range(&self) -> bool {
        match self {
            Self::Origin(key) => key.provider.is_range(),
            Self::Const(_) => false,
            Self::Bip32(key) => key.is_range(),
            Self::MuSig(key) => key.is_range(),
        }
    }

    /// `GetSize`: the bytes of the keys.
    pub(crate) fn size(&self) -> usize {
        match self {
            Self::Origin(key) => key.provider.size(),
            Self::Const(key) => key.pub_key.size(),
            Self::Bip32(_) => 33,
            // Only in contexts with keys of 32 bytes (`core:src/script/descriptor.cpp:738-739`).
            Self::MuSig(_) => 32,
        }
    }

    /// `ToString`.
    pub(crate) fn to_text(&self, params: &AddressParams, kind: KeyTextType) -> Text {
        match self {
            Self::Origin(key) => key.around(
                &key.origin_text(kind, /* normalized */ false),
                &key.provider.to_text(params, kind),
            ),
            Self::Const(key) => key.to_text(),
            Self::Bip32(key) => key.to_text(params, kind, /* normalized */ false),
            Self::MuSig(key) => {
                let mut out = Text::of("musig(");
                for (position, participant) in key.participants.iter().enumerate() {
                    if position > 0 {
                        out.push(",");
                    }
                    out.push(participant.to_text(params, kind).as_str());
                }
                key.push_path(&mut out);
                out
            }
        }
    }

    /// `ToPrivateString`: the text with the private keys that `arg` has, and whether there was one.
    pub(crate) fn to_private_text(
        &self,
        params: &AddressParams,
        arg: &dyn SigningProvider,
    ) -> (Text, bool) {
        match self {
            Self::Origin(key) => {
                let (inner, has_private) = key.provider.to_private_text(params, arg);
                let origin = key.origin_text(KeyTextType::Public, /* normalized */ false);
                (key.around(&origin, &inner), has_private)
            }
            Self::Const(key) => match key.private_key(arg) {
                Some(private) => (Text::of(encode_secret(&private, params).expose()), true),
                None => (key.to_text(), false),
            },
            Self::Bip32(key) => key.to_private_text(params, arg),
            Self::MuSig(key) => {
                let mut any = false;
                let mut out = Text::of("musig(");
                for (position, participant) in key.participants.iter().enumerate() {
                    if position > 0 {
                        out.push(",");
                    }
                    let (text, has_private) = participant.to_private_text(params, arg);
                    any |= has_private;
                    out.push(text.as_str());
                }
                key.push_path(&mut out);
                (out, any)
            }
        }
    }

    /// `ToNormalizedString`: the text with the extended public key after the last hardened step. `None` where Core answers
    /// false: when that key is neither in the cache nor can be derived.
    pub(crate) fn to_normalized_text(
        &self,
        params: &AddressParams,
        arg: &dyn SigningProvider,
        cache: Option<&DescriptorCache>,
    ) -> Option<Text> {
        match self {
            Self::Origin(key) => {
                let inner = key.provider.to_normalized_text(params, arg, cache)?;
                let origin = key.origin_text(KeyTextType::Public, /* normalized */ true);
                // An extended key with hardened steps comes with an origin of its own. Its fingerprint gives way to
                // this one's (`core:src/script/descriptor.cpp:322-330`).
                match inner.as_str().strip_prefix('[') {
                    Some(rest) => {
                        let mut out = Text::of("[");
                        out.push(&origin);
                        out.push(rest.get(8..).unwrap_or_default());
                        Some(out)
                    }
                    None => Some(key.around(&origin, &inner)),
                }
            }
            Self::Const(key) => Some(key.to_text()),
            Self::Bip32(key) => key.to_normalized_text(params, arg, cache),
            Self::MuSig(key) => {
                let mut out = Text::of("musig(");
                for (position, participant) in key.participants.iter().enumerate() {
                    if position > 0 {
                        out.push(",");
                    }
                    let text = participant.to_normalized_text(params, arg, cache)?;
                    out.push(text.as_str());
                }
                key.push_path(&mut out);
                Some(out)
            }
        }
    }

    /// `GetPrivKey`: puts the private key at a position into `out`, when `arg` gives it.
    pub(crate) fn private_key(
        &self,
        position: u32,
        arg: &dyn SigningProvider,
        out: &mut FlatSigningProvider,
    ) {
        match self {
            Self::Origin(key) => key.provider.private_key(position, arg, out),
            Self::Const(key) => {
                if let Some(private) = key.private_key(arg) {
                    out.keys.entry(private.pub_key().id()).or_insert(private);
                }
            }
            Self::Bip32(key) => {
                if let Some(private) = key.private_key(position, arg) {
                    out.keys.entry(private.pub_key().id()).or_insert(private);
                }
            }
            Self::MuSig(key) => {
                for participant in &key.participants {
                    participant.private_key(position, arg, out);
                }
            }
        }
    }

    /// `HavePrivateKeys` (`core:src/script/descriptor.cpp:229-234`, `:806-809`).
    pub(crate) fn have_private_keys(&self, arg: &dyn SigningProvider) -> bool {
        match self {
            Self::MuSig(key) => key
                .participants
                .iter()
                .all(|participant| participant.have_private_keys(arg)),
            _ => {
                let mut out = FlatSigningProvider::new();
                self.private_key(0, arg, &mut out);
                !out.keys.is_empty()
            }
        }
    }

    /// `GetRootPubKey`: the key, if it is one that is not extended. None of a `musig()`.
    pub(crate) fn root_pub_key(&self) -> Option<PubKey> {
        match self {
            Self::Origin(key) => key.provider.root_pub_key(),
            Self::Const(key) => Some(key.pub_key),
            Self::Bip32(_) | Self::MuSig(_) => None,
        }
    }

    /// `GetRootExtPubKey`: the extended key. None of a `musig()`.
    pub(crate) fn root_ext_pub_key(&self) -> Option<&ExtPubKey> {
        match self {
            Self::Origin(key) => key.provider.root_ext_pub_key(),
            Self::Bip32(key) => Some(&key.root),
            Self::Const(_) | Self::MuSig(_) => None,
        }
    }

    /// `IsBIP32`.
    pub(crate) fn is_bip32(&self) -> bool {
        match self {
            Self::Origin(key) => key.provider.is_bip32(),
            Self::Const(_) => false,
            Self::Bip32(_) => true,
            Self::MuSig(key) => key.participants.iter().all(KeyExpr::is_bip32),
        }
    }

    /// `GetKeyCount` (`core:src/script/descriptor.cpp:248`, `:839-842`).
    pub(crate) fn key_count(&self) -> usize {
        match self {
            Self::MuSig(key) => key.participants.len().saturating_add(1),
            _ => 1,
        }
    }

    /// `CanSelfExpand`: whether the key can be had without a cache and without private keys.
    pub(crate) fn can_self_expand(&self) -> bool {
        match self {
            Self::Origin(key) => key.provider.can_self_expand(),
            Self::Const(_) => true,
            Self::Bip32(key) => !key.is_hardened(),
            Self::MuSig(key) => key.participants.iter().all(KeyExpr::can_self_expand),
        }
    }
}

impl OriginKey {
    /// `OriginString` (`core:src/script/descriptor.cpp:280-284`).
    fn origin_text(&self, kind: KeyTextType, normalized: bool) -> String {
        let apostrophe = use_apostrophe(kind, normalized, self.apostrophe);
        let mut out = hex_str(&self.origin.fingerprint);
        out.push_str(&format_hd_keypath(&self.origin.path, apostrophe));
        out
    }

    fn around(&self, origin: &str, inner: &Text) -> Text {
        let mut out = Text::of("[");
        out.push(origin);
        out.push("]");
        out.push(inner.as_str());
        out
    }

    /// `GetPubKey` (`core:src/script/descriptor.cpp:288-306`).
    fn pub_key(
        &self,
        position: u32,
        arg: &dyn SigningProvider,
        out: &mut FlatSigningProvider,
        caches: &mut Caches<'_>,
    ) -> Option<PubKey> {
        // Into a provider of its own: another expression may have put this key into `out` with its origin before it.
        let mut inner = FlatSigningProvider::new();
        let pub_key = self.provider.pub_key(position, arg, &mut inner, caches)?;
        let id = pub_key.id();
        // Core asserts that the key is there.
        let (_, mut origin) = inner.origins.remove(&id)?;
        origin.fingerprint = self.origin.fingerprint;
        origin.path.splice(0..0, self.origin.path.iter().copied());
        out.merge(inner);
        // An explicit origin takes precedence over an implicit one for the same key.
        out.origins.insert(id, (pub_key, origin));
        Some(pub_key)
    }
}

impl ConstKey {
    /// `GetPrivKey` (`core:src/script/descriptor.cpp:358-364`).
    fn private_key(&self, arg: &dyn SigningProvider) -> Option<Key> {
        if self.x_only {
            arg.get_key_by_x_only(&XOnlyPubKey::from_pub_key(&self.pub_key)?)
        } else {
            arg.get_key(&self.pub_key.id())
        }
    }

    /// `GetPubKey` (`core:src/script/descriptor.cpp:368-376`).
    fn pub_key(&self, out: &mut FlatSigningProvider) -> PubKey {
        let id = self.pub_key.id();
        let origin = KeyOriginInfo {
            fingerprint: id.fingerprint(),
            path: Vec::new(),
        };
        out.origins.entry(id).or_insert((self.pub_key, origin));
        out.pub_keys.entry(id).or_insert(self.pub_key);
        self.pub_key
    }

    /// `ToString` (`core:src/script/descriptor.cpp:380`).
    fn to_text(&self) -> Text {
        let hex = hex_str(self.pub_key.as_bytes());
        if self.x_only {
            Text::of(hex.get(2..).unwrap_or_default())
        } else {
            Text::of(&hex)
        }
    }
}

/// What a path gives in private keys: the key at its end, and the one after its last hardened step.
struct DerivedExtKey {
    key: ExtKey,
    last_hardened: Option<ExtKey>,
}

impl Bip32Key {
    /// `GetExtKey` (`core:src/script/descriptor.cpp:433-443`).
    fn ext_key(&self, arg: &dyn SigningProvider) -> Option<ExtKey> {
        let key = arg.get_key(&self.root.pub_key.id())?;
        Some(ExtKey::from_ext_pub_key(&self.root, key))
    }

    /// `GetDerivedExtKey` (`core:src/script/descriptor.cpp:446-456`).
    fn derived_ext_key(&self, arg: &dyn SigningProvider) -> Option<DerivedExtKey> {
        let mut key = self.ext_key(arg)?;
        let mut last_hardened = None;
        for &child in &self.path {
            key = key.derive(child)?;
            if child & HARDENED_FLAG != 0 {
                last_hardened = Some(key.clone());
            }
        }
        Some(DerivedExtKey { key, last_hardened })
    }

    /// `IsHardened` (`core:src/script/descriptor.cpp:458-462`).
    fn is_hardened(&self) -> bool {
        self.derive == DeriveType::Hardened || has_hardened_derivation(&self.path)
    }

    fn is_range(&self) -> bool {
        self.derive != DeriveType::Fixed
    }

    /// The child number a position stands for, if any. A position is below 2^31, as Core's `int` is.
    fn last_child(&self, position: u32) -> Option<u32> {
        match self.derive {
            DeriveType::Fixed => None,
            DeriveType::Unhardened => Some(position),
            DeriveType::Hardened => Some(position | HARDENED_FLAG),
        }
    }

    /// The keys of `GetPubKey` (`core:src/script/descriptor.cpp:477-509`): the final key, its parent, and the one after the
    /// last hardened step when that was passed.
    fn ext_pub_keys(
        &self,
        position: u32,
        arg: &dyn SigningProvider,
        read: Option<&DescriptorCache>,
    ) -> Option<(ExtPubKey, ExtPubKey, Option<ExtPubKey>)> {
        if let Some(cache) = read {
            if let Some(key) = cache.derived(self.expr_index, position) {
                return Some((key.clone(), self.root.clone(), None));
            }
            if self.derive == DeriveType::Hardened {
                return None;
            }
            let parent = cache.parent(self.expr_index)?;
            let key = match self.last_child(position) {
                Some(child) => parent.derive(child)?,
                None => parent.clone(),
            };
            return Some((key, parent.clone(), None));
        }
        if self.is_hardened() {
            let derived = self.derived_ext_key(arg)?;
            let parent = derived.key.neuter();
            let key = match self.last_child(position) {
                Some(child) => derived.key.derive(child)?.neuter(),
                None => parent.clone(),
            };
            return Some((key, parent, derived.last_hardened.map(|key| key.neuter())));
        }
        let mut parent = self.root.clone();
        for &child in &self.path {
            parent = parent.derive(child)?;
        }
        let key = match self.last_child(position) {
            Some(child) => parent.derive(child)?,
            None => parent.clone(),
        };
        Some((key, parent, None))
    }

    /// `GetPubKey` (`core:src/script/descriptor.cpp:469-528`).
    fn pub_key(
        &self,
        position: u32,
        arg: &dyn SigningProvider,
        out: &mut FlatSigningProvider,
        caches: &mut Caches<'_>,
    ) -> Option<PubKey> {
        let (key, parent, last_hardened) = self.ext_pub_keys(position, arg, caches.read)?;
        let pub_key = key.pub_key;
        let mut origin = KeyOriginInfo {
            fingerprint: self.root.id_key_fingerprint(),
            path: self.path.clone(),
        };
        origin.path.extend(self.last_child(position));
        let id = pub_key.id();
        out.origins.entry(id).or_insert((pub_key, origin));
        out.pub_keys.entry(id).or_insert(pub_key);
        if let Some(cache) = caches.write.as_deref_mut() {
            // The parent is of use only when the last step is not hardened.
            if self.derive == DeriveType::Hardened {
                cache.cache_derived(self.expr_index, position, key);
            } else {
                cache.cache_parent(self.expr_index, parent);
                if let Some(key) = last_hardened {
                    cache.cache_last_hardened(self.expr_index, key);
                }
            }
        }
        Some(pub_key)
    }

    /// The path and the wildcard.
    fn push_path(&self, out: &mut Text, apostrophe: bool) {
        out.push(&format_hd_keypath(&self.path, apostrophe));
        match (self.derive, apostrophe) {
            (DeriveType::Fixed, _) => {}
            (DeriveType::Unhardened, _) => out.push("/*"),
            (DeriveType::Hardened, true) => out.push("/*'"),
            (DeriveType::Hardened, false) => out.push("/*h"),
        }
    }

    /// `ToString` (`core:src/script/descriptor.cpp:529-538`).
    fn to_text(&self, params: &AddressParams, kind: KeyTextType, normalized: bool) -> Text {
        let mut out = ext_pub_key_text(&self.root, params);
        self.push_path(&mut out, use_apostrophe(kind, normalized, self.apostrophe));
        out
    }

    /// `ToPrivateString` (`core:src/script/descriptor.cpp:543-556`).
    fn to_private_text(&self, params: &AddressParams, arg: &dyn SigningProvider) -> (Text, bool) {
        match self.ext_key(arg) {
            Some(key) => {
                let mut out = Text::of(encode_ext_key(&key, params).expose());
                self.push_path(&mut out, self.apostrophe);
                (out, true)
            }
            None => {
                let text = self.to_text(params, KeyTextType::Public, /* normalized */ false);
                (text, false)
            }
        }
    }

    /// `ToNormalizedString` (`core:src/script/descriptor.cpp:557-612`).
    fn to_normalized_text(
        &self,
        params: &AddressParams,
        arg: &dyn SigningProvider,
        cache: Option<&DescriptorCache>,
    ) -> Option<Text> {
        if self.derive == DeriveType::Hardened {
            return Some(self.to_text(params, KeyTextType::Public, /* normalized */ true));
        }
        let last_hardened = self
            .path
            .iter()
            .rposition(|child| child & HARDENED_FLAG != 0);
        let Some(last_hardened) = last_hardened else {
            return Some(self.to_text(params, KeyTextType::Public, /* normalized */ false));
        };
        let (origin_path, end_path) = self
            .path
            .split_at_checked(last_hardened.saturating_add(1))?;
        let key = match cache.and_then(|cache| cache.last_hardened(self.expr_index)) {
            Some(key) => key.clone(),
            None => self.derived_ext_key(arg)?.last_hardened?.neuter(),
        };
        let mut out = Text::of("[");
        out.push(&hex_str(&self.root.id_key_fingerprint()));
        out.push(&format_hd_keypath(origin_path, /* apostrophe */ false));
        out.push("]");
        out.push(ext_pub_key_text(&key, params).as_str());
        out.push(&format_hd_keypath(end_path, /* apostrophe */ false));
        if self.is_range() {
            out.push("/*");
        }
        Some(out)
    }

    /// `GetPrivKey` (`core:src/script/descriptor.cpp:613-621`).
    fn private_key(&self, position: u32, arg: &dyn SigningProvider) -> Option<Key> {
        let derived = self.derived_ext_key(arg)?.key;
        match self.last_child(position) {
            Some(child) => Some(derived.derive(child)?.key),
            None => Some(derived.key),
        }
    }
}

/// `EncodeExtPubKey`. Every extended key here has a compressed key, without which Core's asserts.
fn ext_pub_key_text(key: &ExtPubKey, params: &AddressParams) -> Text {
    match encode_ext_pub_key(key, params) {
        Some(text) => Text::of(text.expose()),
        None => Text::new(),
    }
}

impl MuSigKey {
    /// `IsRangedDerivation` (`core:src/script/descriptor.cpp:651`).
    fn is_ranged_derivation(&self) -> bool {
        self.derive != DeriveType::Fixed
    }

    fn is_range(&self) -> bool {
        self.is_ranged_derivation() || self.participants.iter().any(KeyExpr::is_range)
    }

    /// What is after the participants (`core:src/script/descriptor.cpp:749-753`): always with `h`, if a hardened step were
    /// allowed.
    fn push_path(&self, out: &mut Text) {
        out.push(")");
        out.push(&format_hd_keypath(&self.path, /* apostrophe */ false));
        if self.is_ranged_derivation() {
            out.push("/*");
        }
    }

    /// `GetPubKey` (`core:src/script/descriptor.cpp:674-736`). When the participants are not ranged Core asks them at
    /// position 0 first and again at the position wanted; both are the same keys.
    fn pub_key(
        &self,
        position: u32,
        arg: &dyn SigningProvider,
        out: &mut FlatSigningProvider,
        caches: &mut Caches<'_>,
    ) -> Option<PubKey> {
        let mut keys = Vec::with_capacity(self.participants.len());
        for participant in &self.participants {
            keys.push(participant.pub_key(position, arg, out, caches)?);
        }
        keys.sort();
        let aggregate = aggregate_pub_keys(&keys)?;
        let pub_key = if self.is_ranged_derivation() || !self.path.is_empty() {
            // The parser allows this only without ranged participants.
            let derived = Bip32Key {
                expr_index: self.expr_index,
                root: synthetic_ext_pub_key(&aggregate),
                path: self.path.clone(),
                derive: self.derive,
                apostrophe: false,
            };
            derived.pub_key(position, &DummySigningProvider, out, caches)?
        } else {
            let fixed = ConstKey {
                expr_index: self.expr_index,
                pub_key: aggregate,
                x_only: false,
            };
            fixed.pub_key(out)
        };
        out.aggregate_pub_keys.entry(aggregate).or_insert(keys);
        Some(pub_key)
    }
}
