//! Parsed descriptors: `Descriptor` (`core:src/script/descriptor.h:91-211`), `DescriptorImpl` and its kinds
//! (`core:src/script/descriptor.cpp:854-1839`).

use std::collections::BTreeSet;

use rbw_coreutil::hex_str;
use rbw_keys::bip32::HARDENED_FLAG;
use rbw_keys::hash::sha256;
use rbw_keys::key_io::encode_destination;
use rbw_keys::opcode::{OP_CHECKSIG, OP_CHECKSIGADD, OP_NUMEQUAL};
use rbw_keys::solver::{script_for_multisig, script_for_raw_pub_key};
use rbw_keys::taproot::LEAF_TAPSCRIPT;
use rbw_keys::{
    AddressParams, Destination, ExtPubKey, PubKey, Script, SecretString, XOnlyPubKey,
    extract_destination, script_for_destination,
};

use crate::cache::DescriptorCache;
use crate::checksum::checksum;
use crate::key_expr::{Caches, KeyExpr, KeyTextType};
use crate::miniscript::{self, Miniscript};
use crate::output_type::OutputType;
use crate::redacted_debug;
use crate::signing_provider::{
    DummySigningProvider, FlatSigningProvider, ScriptId, SigningProvider,
};
use crate::taproot::TaprootBuilder;
use crate::text::Text;

/// `WITNESS_SCALE_FACTOR` (`core:src/consensus/consensus.h:21`).
const WITNESS_SCALE_FACTOR: i64 = 4;

/// `DescriptorImpl::StringType` (`core:src/script/descriptor.cpp:891-898`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextType {
    Public,
    Private,
    Normalized,
    Canonical,
    Compat,
}

/// The classes derived from `DescriptorImpl`, with what they hold besides keys and subdescriptors.
#[derive(Clone)]
pub(crate) enum Kind {
    /// `AddressDescriptor` (`core:src/script/descriptor.cpp:1163-1186`).
    Address(Destination),
    /// `RawDescriptor` (`core:src/script/descriptor.cpp:1188-1214`).
    Raw(Script),
    /// `PKDescriptor` (`core:src/script/descriptor.cpp:1216-1254`).
    Pk { x_only: bool },
    /// `PKHDescriptor` (`core:src/script/descriptor.cpp:1256-1287`).
    Pkh,
    /// `WPKHDescriptor` (`core:src/script/descriptor.cpp:1289-1320`).
    Wpkh,
    /// `ComboDescriptor` (`core:src/script/descriptor.cpp:1322-1347`).
    Combo,
    /// `MultisigDescriptor` (`core:src/script/descriptor.cpp:1349-1393`).
    Multisig { threshold: i32, sorted: bool },
    /// `MultiADescriptor` (`core:src/script/descriptor.cpp:1395-1439`).
    MultiA { threshold: i32, sorted: bool },
    /// `SHDescriptor` (`core:src/script/descriptor.cpp:1441-1489`).
    Sh,
    /// `WSHDescriptor` (`core:src/script/descriptor.cpp:1491-1530`).
    Wsh,
    /// `TRDescriptor` (`core:src/script/descriptor.cpp:1532-1616`): the depths of the subdescriptors in the tree.
    Tr { depths: Vec<usize> },
    /// `MiniscriptDescriptor` (`core:src/script/descriptor.cpp:1708-1788`).
    Miniscript(Box<Miniscript>),
    /// `RawTRDescriptor` (`core:src/script/descriptor.cpp:1790-1823`).
    RawTr,
    /// `UnusedDescriptor` (`core:src/script/descriptor.cpp:1825-1839`).
    Unused,
}

/// `DescriptorImpl` (`core:src/script/descriptor.cpp:855-1161`).
#[derive(Clone)]
pub(crate) struct Node {
    pub(crate) kind: Kind,
    /// `m_pubkey_args`.
    pub(crate) keys: Vec<KeyExpr>,
    /// `m_subdescriptor_args`.
    pub(crate) subs: Vec<Node>,
}

fn int(size: usize) -> i64 {
    i64::try_from(size).unwrap_or(i64::MAX)
}

/// `BuildScript(n).size()` (`core:src/script/script.h:611-616`): the bytes of a number in a script.
fn number_size(number: i64) -> i64 {
    int(Script::new().int(number).len())
}

/// The longest ECDSA signature with its hash type: 72 bytes, or 71 with a low R.
fn signature_size(use_max_sig: bool) -> i64 {
    if use_max_sig { 72 } else { 71 }
}

/// `GetSizeOfCompactSize` (`core:src/serialize.h:291-297`).
fn compact_size_len(size: i64) -> i64 {
    match size {
        ..253 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// The only subdescriptor of `sh()` and `wsh()`.
fn only(subs: &[Node]) -> Option<&Node> {
    subs.first()
}

impl Node {
    pub(crate) fn of_key(kind: Kind, key: KeyExpr) -> Self {
        Self {
            kind,
            keys: vec![key],
            subs: Vec::new(),
        }
    }

    pub(crate) fn of_keys(kind: Kind, keys: Vec<KeyExpr>) -> Self {
        Self {
            kind,
            keys,
            subs: Vec::new(),
        }
    }

    pub(crate) fn of_sub(kind: Kind, sub: Node) -> Self {
        Self {
            kind,
            keys: Vec::new(),
            subs: vec![sub],
        }
    }

    pub(crate) fn of_nothing(kind: Kind) -> Self {
        Self {
            kind,
            keys: Vec::new(),
            subs: Vec::new(),
        }
    }

    /// `m_name`.
    fn name(&self) -> &'static str {
        match &self.kind {
            Kind::Address(_) => "addr",
            Kind::Raw(_) => "raw",
            Kind::Pk { .. } => "pk",
            Kind::Pkh => "pkh",
            Kind::Wpkh => "wpkh",
            Kind::Combo => "combo",
            Kind::Multisig { sorted: false, .. } => "multi",
            Kind::Multisig { sorted: true, .. } => "sortedmulti",
            Kind::MultiA { sorted: false, .. } => "multi_a",
            Kind::MultiA { sorted: true, .. } => "sortedmulti_a",
            Kind::Sh => "sh",
            Kind::Wsh => "wsh",
            Kind::Tr { .. } => "tr",
            // Not printed.
            Kind::Miniscript(_) => "?",
            Kind::RawTr => "rawtr",
            Kind::Unused => "unused",
        }
    }

    /// `ToStringExtra`.
    fn extra_text(&self, params: &AddressParams) -> Text {
        match &self.kind {
            Kind::Address(destination) => Text::of(&encode_destination(destination, params)),
            Kind::Raw(script) => Text::of(&hex_str(script.as_bytes())),
            Kind::Multisig { threshold, .. } | Kind::MultiA { threshold, .. } => {
                Text::of(&threshold.to_string())
            }
            _ => Text::new(),
        }
    }

    /// `IsSolvable`.
    fn is_solvable(&self) -> bool {
        !matches!(self.kind, Kind::Address(_) | Kind::Raw(_))
            && self.subs.iter().all(Node::is_solvable)
    }

    /// `HavePrivateKeys` (`core:src/script/descriptor.cpp:910-923`).
    fn have_private_keys(&self, arg: &dyn SigningProvider) -> bool {
        if self.keys.is_empty() && self.subs.is_empty() {
            return false;
        }
        self.subs.iter().all(|sub| sub.have_private_keys(arg))
            && self.keys.iter().all(|key| key.have_private_keys(arg))
    }

    /// `IsRange` (`core:src/script/descriptor.cpp:926-935`).
    fn is_range(&self) -> bool {
        self.keys.iter().any(KeyExpr::is_range) || self.subs.iter().any(Node::is_range)
    }

    /// `ToStringSubScriptHelper` (`core:src/script/descriptor.cpp:938-954`, and `:1553-1587` for `tr()`): the text of the
    /// subdescriptors and whether it is good. `None` where Core answers false for a text without private keys.
    fn sub_text(&self, print: &Print<'_>) -> Option<(Text, bool)> {
        let is_private = print.kind == TextType::Private;
        let mut any_success = !is_private;
        let mut out = Text::new();
        let Kind::Tr { depths } = &self.kind else {
            for (position, sub) in self.subs.iter().enumerate() {
                if position > 0 {
                    out.push(",");
                }
                let (text, success) = sub.text(print)?;
                any_success |= success;
                out.push(text.as_str());
            }
            return Some((out, any_success));
        };
        // Without subdescriptors a private text is good only by its internal key, which is this one's caller's.
        let mut path: Vec<bool> = Vec::new();
        for (position, (sub, &depth)) in self.subs.iter().zip(depths).enumerate() {
            if position > 0 {
                out.push(",");
            }
            while path.len() <= depth {
                if !path.is_empty() {
                    out.push("{");
                }
                path.push(false);
            }
            let (text, success) = sub.text(print)?;
            any_success |= success;
            out.push(text.as_str());
            while path.last() == Some(&true) {
                if path.len() > 1 {
                    out.push("}");
                }
                path.pop();
            }
            if let Some(last) = path.last_mut() {
                *last = true;
            }
        }
        Some((out, any_success))
    }

    /// `ToStringHelper` (`core:src/script/descriptor.cpp:957-996`). `None` where Core answers false for a text without
    /// private keys; for one with them the flag says whether there was one.
    fn text(&self, print: &Print<'_>) -> Option<(Text, bool)> {
        if let Kind::Miniscript(node) = &self.kind {
            return miniscript::text(node, &self.keys, print);
        }
        let extra = self.extra_text(print.params);
        let mut has_arguments = !extra.is_empty();
        let mut any_success = print.kind != TextType::Private;
        let mut out = Text::of(self.name());
        out.push("(");
        out.push(extra.as_str());
        for key in &self.keys {
            if has_arguments {
                out.push(",");
            }
            has_arguments = true;
            let text = match print.kind {
                TextType::Normalized => {
                    key.to_normalized_text(print.params, print.arg, print.cache)?
                }
                TextType::Private => {
                    let (text, has_private) = key.to_private_text(print.params, print.arg);
                    any_success |= has_private;
                    text
                }
                TextType::Public => key.to_text(print.params, KeyTextType::Public),
                TextType::Compat => key.to_text(print.params, KeyTextType::Compat),
                TextType::Canonical => key.to_text(print.params, KeyTextType::Canonical),
            };
            out.push(text.as_str());
        }
        let (subs, success) = self.sub_text(print)?;
        any_success |= success;
        if has_arguments && !subs.is_empty() {
            out.push(",");
        }
        out.push(subs.as_str());
        out.push(")");
        Some((out, any_success))
    }

    /// `MakeScripts`: the scripts for keys and subscripts. What is needed to solve them is put into `out`.
    fn make_scripts(
        &self,
        keys: &[PubKey],
        scripts: &[Script],
        out: &mut FlatSigningProvider,
    ) -> Option<Vec<Script>> {
        let script = match &self.kind {
            Kind::Address(destination) => script_for_destination(destination),
            Kind::Raw(script) => script.clone(),
            Kind::Pk { x_only: true } => Script::new()
                .data(&XOnlyPubKey::from_pub_key(keys.first()?)?.0)
                .op(OP_CHECKSIG),
            Kind::Pk { x_only: false } => script_for_raw_pub_key(keys.first()?),
            Kind::Pkh => script_for_destination(&Destination::pub_key_hash(keys.first()?)),
            Kind::Wpkh => script_for_destination(&Destination::witness_v0_key_hash(keys.first()?)),
            Kind::Combo => return Some(combo_scripts(keys.first()?, out)),
            Kind::Multisig {
                threshold,
                sorted: false,
            } => script_for_multisig(*threshold, keys),
            Kind::Multisig {
                threshold,
                sorted: true,
            } => {
                let mut keys = keys.to_vec();
                keys.sort();
                script_for_multisig(*threshold, &keys)
            }
            Kind::MultiA { threshold, sorted } => {
                let mut keys: Vec<XOnlyPubKey> = keys
                    .iter()
                    .map(XOnlyPubKey::from_pub_key)
                    .collect::<Option<_>>()?;
                if *sorted {
                    keys.sort();
                }
                let mut script = Script::new();
                for (position, key) in keys.iter().enumerate() {
                    script = script.data(&key.0).op(if position == 0 {
                        OP_CHECKSIG
                    } else {
                        OP_CHECKSIGADD
                    });
                }
                script.int(i64::from(*threshold)).op(OP_NUMEQUAL)
            }
            Kind::Sh => {
                let inner = scripts.first()?;
                out.scripts
                    .entry(ScriptId::of(inner))
                    .or_insert_with(|| inner.clone());
                script_for_destination(&Destination::script_hash(inner))
            }
            Kind::Wsh => {
                let inner = scripts.first()?;
                out.scripts
                    .entry(ScriptId::of(inner))
                    .or_insert_with(|| inner.clone());
                script_for_destination(&Destination::witness_v0_script_hash(inner))
            }
            Kind::Tr { depths } => {
                let mut builder = TaprootBuilder::new();
                for (&depth, script) in depths.iter().zip(scripts) {
                    builder.add(
                        depth,
                        script.as_bytes(),
                        LEAF_TAPSCRIPT,
                        /* track */ true,
                    );
                }
                let internal_key = XOnlyPubKey::from_pub_key(keys.first()?)?;
                // Core answers no scripts for a tree that is not whole, and for a key that is no point.
                let Some(output) = builder.finalize(&internal_key) else {
                    return Some(Vec::new());
                };
                out.tr_trees.insert(output, builder);
                script_for_destination(&Destination::WitnessV1Taproot(output))
            }
            Kind::Miniscript(node) => miniscript::make_script(node, keys, out)?,
            Kind::RawTr => {
                let output = XOnlyPubKey::from_pub_key(keys.first()?)?;
                if !output.is_fully_valid() {
                    return Some(Vec::new());
                }
                script_for_destination(&Destination::WitnessV1Taproot(output))
            }
            Kind::Unused => return Some(Vec::new()),
        };
        Some(vec![script])
    }

    /// `ExpandHelper` (`core:src/script/descriptor.cpp:1027-1050`).
    fn expand(
        &self,
        position: u32,
        arg: &dyn SigningProvider,
        out: &mut FlatSigningProvider,
        caches: &mut Caches<'_>,
    ) -> Option<Vec<Script>> {
        // Into a provider of its own, so that nothing is put out on failure.
        let mut inner = FlatSigningProvider::new();
        let mut keys = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            keys.push(key.pub_key(position, arg, &mut inner, caches)?);
        }
        let mut scripts = Vec::with_capacity(self.subs.len());
        for sub in &self.subs {
            let made = sub.expand(position, arg, &mut inner, caches)?;
            // Core asserts that a subdescriptor has one script.
            let [script] = <[Script; 1]>::try_from(made).ok()?;
            scripts.push(script);
        }
        out.merge(inner);
        self.make_scripts(&keys, &scripts, out)
    }

    /// `ExpandPrivate` (`core:src/script/descriptor.cpp:1063-1071`).
    fn expand_private(
        &self,
        position: u32,
        arg: &dyn SigningProvider,
        out: &mut FlatSigningProvider,
    ) {
        for key in &self.keys {
            key.private_key(position, arg, out);
        }
        for sub in &self.subs {
            sub.expand_private(position, arg, out);
        }
    }

    /// `GetOutputType`.
    fn output_type(&self) -> Option<OutputType> {
        match &self.kind {
            Kind::Address(destination) => OutputType::of_destination(destination),
            Kind::Raw(script) => OutputType::of_destination(&extract_destination(script).1),
            Kind::Pkh => Some(OutputType::Legacy),
            Kind::Wpkh | Kind::Wsh => Some(OutputType::Bech32),
            Kind::Sh if self.is_segwit_in_sh() => Some(OutputType::P2shSegwit),
            Kind::Sh => Some(OutputType::Legacy),
            Kind::Tr { .. } | Kind::RawTr => Some(OutputType::Bech32m),
            Kind::Pk { .. }
            | Kind::Combo
            | Kind::Multisig { .. }
            | Kind::MultiA { .. }
            | Kind::Miniscript(_)
            | Kind::Unused => None,
        }
    }

    /// `SHDescriptor::IsSegwit` (`core:src/script/descriptor.cpp:1452`).
    fn is_segwit_in_sh(&self) -> bool {
        only(&self.subs).and_then(Node::output_type) == Some(OutputType::Bech32)
    }

    /// `ScriptSize`.
    fn script_size(&self) -> Option<i64> {
        match &self.kind {
            Kind::Address(destination) => Some(int(script_for_destination(destination).len())),
            Kind::Raw(script) => Some(int(script.len())),
            Kind::Pk { x_only: true } => Some(1 + 32 + 1),
            Kind::Pk { x_only: false } => Some(1 + int(self.keys.first()?.size()) + 1),
            Kind::Pkh => Some(1 + 1 + 1 + 20 + 1 + 1),
            Kind::Wpkh => Some(1 + 1 + 20),
            Kind::Multisig { threshold, .. } => {
                let keys: i64 = self.keys.iter().map(|key| 1 + int(key.size())).sum();
                Some(
                    1 + number_size(int(self.keys.len()))
                        + number_size(i64::from(*threshold))
                        + keys,
                )
            }
            Kind::MultiA { threshold, .. } => {
                Some((1 + 32 + 1) * int(self.keys.len()) + number_size(i64::from(*threshold)) + 1)
            }
            Kind::Sh => Some(1 + 1 + 20 + 1),
            Kind::Wsh | Kind::Tr { .. } | Kind::RawTr => Some(1 + 1 + 32),
            Kind::Miniscript(node) => Some(int(node.script_size())),
            Kind::Combo | Kind::Unused => None,
        }
    }

    /// `MaxSatSize`: the bytes of the greatest satisfaction, without regard to where they go.
    fn max_sat_size(&self, use_max_sig: bool) -> Option<i64> {
        let signature = signature_size(use_max_sig);
        match &self.kind {
            Kind::Pk { x_only: true } => Some(1 + 65),
            Kind::Pk { x_only: false } => Some(1 + signature),
            Kind::Pkh => Some(1 + signature + 1 + int(self.keys.first()?.size())),
            Kind::Wpkh => Some(1 + signature + 1 + 33),
            Kind::Multisig { threshold, .. } => Some(1 + (1 + signature) * i64::from(*threshold)),
            Kind::MultiA { threshold, .. } => {
                let threshold = i64::from(*threshold);
                Some((1 + 65) * threshold + (int(self.keys.len()) - threshold))
            }
            Kind::Wsh => {
                let sub = only(&self.subs)?;
                let satisfaction = sub.max_sat_size(use_max_sig)?;
                let script = sub.script_size()?;
                Some(compact_size_len(script) + script + satisfaction)
            }
            // Core always takes a signature with a high R here.
            Kind::Miniscript(node) => node.witness_size().map(i64::from),
            Kind::Address(_)
            | Kind::Raw(_)
            | Kind::Combo
            | Kind::Sh
            | Kind::Tr { .. }
            | Kind::RawTr
            | Kind::Unused => None,
        }
    }

    /// `MaxSatisfactionWeight`.
    fn max_satisfaction_weight(&self, use_max_sig: bool) -> Option<i64> {
        match &self.kind {
            Kind::Pk { .. } | Kind::Pkh | Kind::Multisig { .. } => {
                Some(self.max_sat_size(use_max_sig)? * WITNESS_SCALE_FACTOR)
            }
            Kind::Wpkh | Kind::Wsh => self.max_sat_size(use_max_sig),
            Kind::Sh => {
                let sub = only(&self.subs)?;
                let satisfaction = sub.max_sat_size(use_max_sig)?;
                // The subscript is never in the witness.
                let script = (1 + sub.script_size()?) * WITNESS_SCALE_FACTOR;
                if self.is_segwit_in_sh() {
                    Some(script + satisfaction)
                } else {
                    Some(script + satisfaction * WITNESS_SCALE_FACTOR)
                }
            }
            // Core assumes that the key path is spent (`core:src/script/descriptor.cpp:1600`, `:1810`).
            Kind::Tr { .. } | Kind::RawTr => Some(1 + 65),
            Kind::Address(_)
            | Kind::Raw(_)
            | Kind::Combo
            | Kind::MultiA { .. }
            | Kind::Miniscript(_)
            | Kind::Unused => None,
        }
    }

    /// `MaxSatisfactionElems`.
    fn max_satisfaction_elems(&self) -> Option<i64> {
        match &self.kind {
            Kind::Pk { .. } | Kind::Tr { .. } | Kind::RawTr => Some(1),
            Kind::Pkh | Kind::Wpkh => Some(2),
            Kind::Multisig { threshold, .. } => Some(1 + i64::from(*threshold)),
            Kind::MultiA { .. } => Some(int(self.keys.len())),
            Kind::Sh | Kind::Wsh => Some(1 + only(&self.subs)?.max_satisfaction_elems()?),
            Kind::Miniscript(node) => node.stack_size().map(i64::from),
            Kind::Address(_) | Kind::Raw(_) | Kind::Combo | Kind::Unused => None,
        }
    }

    /// `GetPubKeys` (`core:src/script/descriptor.cpp:1089-1100`).
    fn root_keys(&self, pub_keys: &mut BTreeSet<PubKey>, ext_pub_keys: &mut ExtPubKeySet) {
        for key in &self.keys {
            pub_keys.extend(key.root_pub_key());
            if let Some(key) = key.root_ext_pub_key() {
                ext_pub_keys.insert(key);
            }
        }
        for sub in &self.subs {
            sub.root_keys(pub_keys, ext_pub_keys);
        }
    }

    /// `Warnings` (`core:src/script/descriptor.cpp:1107-1114`).
    fn warnings(&self) -> Vec<String> {
        let mut all = match &self.kind {
            Kind::Miniscript(node) => miniscript::warnings(node),
            _ => Vec::new(),
        };
        all.extend(self.subs.iter().flat_map(Node::warnings));
        all
    }

    /// `GetMaxKeyExpr` (`core:src/script/descriptor.cpp:1116-1131`).
    fn max_key_expr(&self) -> u32 {
        let own = self.keys.iter().map(KeyExpr::expr_index);
        own.chain(self.subs.iter().map(Node::max_key_expr))
            .max()
            .unwrap_or(0)
    }

    /// `GetKeyCount` (`core:src/script/descriptor.cpp:1133-1148`).
    fn key_count(&self) -> usize {
        let own: usize = self.keys.iter().map(KeyExpr::key_count).sum();
        own.saturating_add(self.subs.iter().map(Node::key_count).sum())
    }

    /// `CanSelfExpand` (`core:src/script/descriptor.cpp:1151-1160`).
    fn can_self_expand(&self) -> bool {
        self.keys.iter().all(KeyExpr::can_self_expand)
            && self.subs.iter().all(Node::can_self_expand)
    }
}

/// `ComboDescriptor::MakeScripts` (`core:src/script/descriptor.cpp:1326-1339`): P2PK, P2PKH and, for a compressed key, P2WPKH
/// and P2SH-P2WPKH.
fn combo_scripts(key: &PubKey, out: &mut FlatSigningProvider) -> Vec<Script> {
    let mut scripts = vec![
        script_for_raw_pub_key(key),
        script_for_destination(&Destination::pub_key_hash(key)),
    ];
    if key.is_compressed() {
        let witness = script_for_destination(&Destination::witness_v0_key_hash(key));
        out.scripts
            .entry(ScriptId::of(&witness))
            .or_insert_with(|| witness.clone());
        let nested = script_for_destination(&Destination::script_hash(&witness));
        scripts.push(witness);
        scripts.push(nested);
    }
    scripts
}

/// The arguments of `ToStringHelper` that stay the same for the whole text.
pub(crate) struct Print<'a> {
    pub(crate) params: &'a AddressParams,
    pub(crate) arg: &'a dyn SigningProvider,
    pub(crate) kind: TextType,
    pub(crate) cache: Option<&'a DescriptorCache>,
}

/// `AddChecksum` (`core:src/script/descriptor.cpp:171`).
fn add_checksum(mut text: Text) -> SecretString {
    let sum = checksum(text.as_str()).unwrap_or_default();
    text.push("#");
    text.push(&sum);
    text.into_secret()
}

/// Extended public keys in `std::set<CExtPubKey>`'s order, which is by key and then by chain code
/// (`core:src/pubkey.h:359-367`). Of keys that differ only in depth, fingerprint or child number the first one stays.
#[derive(Clone, Default)]
pub struct ExtPubKeySet(Vec<ExtPubKey>);

impl ExtPubKeySet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a key, unless one that compares equal is there.
    pub fn insert(&mut self, key: &ExtPubKey) {
        if let Err(position) = self.0.binary_search_by(|own| own.compare(key)) {
            self.0.insert(position, key.clone());
        }
    }

    /// The keys in order.
    pub fn as_slice(&self) -> &[ExtPubKey] {
        &self.0
    }
}

/// The answer of [`Descriptor::to_private_string`].
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateString {
    /// The text with a private key wherever the provider has it, and public keys elsewhere. `None` for `addr()` and
    /// `raw()`, where Core leaves the caller's text as it is (`core:src/script/descriptor.cpp:1179`, `:1206`).
    pub text: Option<SecretString>,
    /// Whether there is a private key in it. This is Core's answer.
    pub has_private_key: bool,
}

/// A parsed or inferred descriptor: `Descriptor` (`core:src/script/descriptor.h:108-211`).
///
/// It holds no private keys. The functions that need them ask a [`SigningProvider`]. Where Core lets the provider asked and
/// the provider filled be one, here they are two.
///
/// A position is below 2^31, as Core's `int` is; the functions that take one answer nothing for a greater one.
#[derive(Clone)]
pub struct Descriptor {
    params: &'static AddressParams,
    node: Node,
}

impl Descriptor {
    pub(crate) fn new(params: &'static AddressParams, node: Node) -> Self {
        Self { params, node }
    }

    fn print(
        &self,
        kind: TextType,
        arg: &dyn SigningProvider,
        cache: Option<&DescriptorCache>,
    ) -> Option<(Text, bool)> {
        self.node.text(&Print {
            params: self.params,
            arg,
            kind,
            cache,
        })
    }

    /// The text of a kind that always has one.
    fn public_text(&self, kind: TextType) -> SecretString {
        let text = self
            .print(kind, &DummySigningProvider, None)
            .map(|(text, _success)| text);
        add_checksum(text.unwrap_or_else(Text::new))
    }

    /// `ToString` (`core:src/script/descriptor.cpp:998-1003`): the text with its checksum. Hardened steps are printed as they
    /// were written.
    #[allow(clippy::inherent_to_string)] // Not `Display`: a descriptor is a secret.
    pub fn to_string(&self) -> SecretString {
        self.public_text(TextType::Public)
    }

    /// `ToString` with `compat_format`: hardened steps with `'`.
    pub fn to_compat_string(&self) -> SecretString {
        self.public_text(TextType::Compat)
    }

    /// `ToCanonicalString` (`core:src/script/descriptor.cpp:1005-1010`): hardened steps with `h`.
    pub fn to_canonical_string(&self) -> SecretString {
        self.public_text(TextType::Canonical)
    }

    /// `ToPrivateString` (`core:src/script/descriptor.cpp:1012-1017`).
    pub fn to_private_string(&self, provider: &dyn SigningProvider) -> PrivateString {
        if matches!(self.node.kind, Kind::Address(_) | Kind::Raw(_)) {
            return PrivateString {
                text: None,
                has_private_key: false,
            };
        }
        let printed = self.print(TextType::Private, provider, None);
        PrivateString {
            has_private_key: printed.as_ref().is_some_and(|(_text, success)| *success),
            text: printed.map(|(text, _success)| add_checksum(text)),
        }
    }

    /// `ToNormalizedString` (`core:src/script/descriptor.cpp:1019-1024`): the text with each extended key after its last
    /// hardened step. `None`, where Core answers false, when such a key is neither in the cache nor can be derived from the
    /// provider's keys.
    pub fn to_normalized_string(
        &self,
        provider: &dyn SigningProvider,
        cache: Option<&DescriptorCache>,
    ) -> Option<SecretString> {
        self.print(TextType::Normalized, provider, cache)
            .map(|(text, _success)| add_checksum(text))
    }

    /// `CompatDescriptorHash` (`core:src/script/descriptor.cpp:3025-3031`): the SHA-256 of [`Descriptor::to_compat_string`],
    /// the key of a descriptor in a wallet's database. In the order of the bytes; a `uint256` is printed from the last one.
    pub fn compat_hash(&self) -> [u8; 32] {
        sha256(self.to_compat_string().expose().as_bytes())
    }

    /// `IsRange`: whether the scripts depend on the position.
    pub fn is_range(&self) -> bool {
        self.node.is_range()
    }

    /// `IsSolvable`: whether it says everything but the private keys. False for `addr()` and `raw()`.
    pub fn is_solvable(&self) -> bool {
        self.node.is_solvable()
    }

    /// `IsSingleType`: whether there is at most one script. False for `combo()`.
    pub fn is_single_type(&self) -> bool {
        !matches!(self.node.kind, Kind::Combo)
    }

    /// `HavePrivateKeys`: whether the provider has every private key. False for a descriptor without keys.
    pub fn have_private_keys(&self, provider: &dyn SigningProvider) -> bool {
        self.node.have_private_keys(provider)
    }

    /// `CanSelfExpand`: whether the scripts can be made without a cache and without private keys.
    pub fn can_self_expand(&self) -> bool {
        self.node.can_self_expand()
    }

    /// `Expand` (`core:src/script/descriptor.cpp:1052-1055`): the scripts at a position. What is needed to solve them is put
    /// into `out`, and what is needed to make them again without private keys into the cache. `None`, where Core answers
    /// false, when a hardened step needs a private key that the provider has not. The list can be empty.
    pub fn expand(
        &self,
        position: u32,
        provider: &dyn SigningProvider,
        out: &mut FlatSigningProvider,
        write_cache: Option<&mut DescriptorCache>,
    ) -> Option<Vec<Script>> {
        if position & HARDENED_FLAG != 0 {
            return None;
        }
        let mut caches = Caches {
            read: None,
            write: write_cache,
        };
        self.node.expand(position, provider, out, &mut caches)
    }

    /// `ExpandFromCache` (`core:src/script/descriptor.cpp:1057-1060`): [`Descriptor::expand`] with the keys of a cache. `None`
    /// when one is not in it.
    pub fn expand_from_cache(
        &self,
        position: u32,
        read_cache: &DescriptorCache,
        out: &mut FlatSigningProvider,
    ) -> Option<Vec<Script>> {
        if position & HARDENED_FLAG != 0 {
            return None;
        }
        let mut caches = Caches {
            read: Some(read_cache),
            write: None,
        };
        self.node
            .expand(position, &DummySigningProvider, out, &mut caches)
    }

    /// `ExpandPrivate` (`core:src/script/descriptor.cpp:1063-1071`): puts the private keys at a position into `out`, as far as
    /// the provider has them.
    pub fn expand_private(
        &self,
        position: u32,
        provider: &dyn SigningProvider,
        out: &mut FlatSigningProvider,
    ) {
        if position & HARDENED_FLAG == 0 {
            self.node.expand_private(position, provider, out);
        }
    }

    /// `GetOutputType`: the kind of address of its scripts, `None` if they have none or several.
    pub fn output_type(&self) -> Option<OutputType> {
        self.node.output_type()
    }

    /// `ScriptSize`: the bytes of its script.
    pub fn script_size(&self) -> Option<i64> {
        self.node.script_size()
    }

    /// `MaxSatisfactionWeight`: the greatest weight of what satisfies the script. With `use_max_sig` an ECDSA signature has 72
    /// bytes, otherwise 71.
    pub fn max_satisfaction_weight(&self, use_max_sig: bool) -> Option<i64> {
        self.node.max_satisfaction_weight(use_max_sig)
    }

    /// `MaxSatisfactionElems`: the greatest number of stack elements of what satisfies the script.
    pub fn max_satisfaction_elems(&self) -> Option<i64> {
        self.node.max_satisfaction_elems()
    }

    /// `GetPubKeys`: adds the keys and extended keys of its expressions, as they are before derivation. None of a `musig()`.
    pub fn pub_keys(&self, pub_keys: &mut BTreeSet<PubKey>, ext_pub_keys: &mut ExtPubKeySet) {
        self.node.root_keys(pub_keys, ext_pub_keys);
    }

    /// `HasScripts`: false for `unused()`.
    pub fn has_scripts(&self) -> bool {
        !matches!(self.node.kind, Kind::Unused)
    }

    /// `Warnings`: what is unsafe about its miniscripts. There is no secret in it but the number of an `older()`.
    pub fn warnings(&self) -> Vec<String> {
        self.node.warnings()
    }

    /// `GetMaxKeyExpr`: the greatest number of a key expression. Core uses it in tests.
    pub fn max_key_expr(&self) -> u32 {
        self.node.max_key_expr()
    }

    /// `GetKeyCount`: the number of keys, where a `musig()` counts as one more than its participants. Core uses it in tests.
    pub fn key_count(&self) -> usize {
        self.node.key_count()
    }
}

redacted_debug! {
    Descriptor => "Descriptor",
    ExtPubKeySet => "ExtPubKeySet",
    PrivateString => "PrivateString",
}
