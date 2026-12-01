//! Miniscript in descriptors: `KeyParser`, the two branches of the parser and of the inference that come to it, and
//! `MiniscriptDescriptor` with its `ScriptMaker` and `StringMaker` (`core:src/script/descriptor.cpp:1618-1788`, `:2264-2371`,
//! `:2714-2786`, `:2928-2941`).
//!
//! A key of a miniscript is a number: which of the descriptor's keys it is.

use std::cell::OnceCell;
use std::cmp::Ordering;

use rbw_keys::hash::hash160;
use rbw_keys::{KeyId, PubKey, Script, SecretString, XOnlyPubKey};
use rbw_miniscript::{
    Fragment, FromScriptContext, FromStringContext, MiniscriptContext, SEQUENCE_LOCKTIME_TYPE_FLAG,
    ToScriptContext, ToStringContext,
};

use crate::descriptor::{Kind, Node, Print, TextType};
use crate::infer::{infer_key_hash, infer_pub_key, infer_x_only_pub_key};
use crate::key_expr::{Caches, KeyExpr, KeyTextType};
use crate::parse::{Context, Message, ParseError, Parser, branches};
use crate::signing_provider::{FlatSigningProvider, SigningProvider};
use crate::text::Text;

/// A parsed miniscript.
pub(crate) type Miniscript = rbw_miniscript::Node<u32>;

/// `SEQUENCE_LOCKTIME_MASK` (`core:src/primitives/transaction.h:105`).
const SEQUENCE_LOCKTIME_MASK: u32 = 0xffff;

/// Where the keys of a miniscript are read from.
enum Source<'a, 'b> {
    /// A text. `m_out` of Core's is the parser's provider.
    Text(&'a mut Parser<'b>),
    /// A script, and `m_in`.
    Script(&'a dyn SigningProvider),
}

/// What a key is compared by. A key that cannot be derived is before one that can, and is compared by its text.
#[derive(PartialEq, Eq)]
enum SortKey {
    Text(SecretString),
    Key(PubKey),
}

impl Ord for SortKey {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Text(a), Self::Text(b)) => a.expose().cmp(b.expose()),
            (Self::Text(_), Self::Key(_)) => Ordering::Less,
            (Self::Key(_), Self::Text(_)) => Ordering::Greater,
            (Self::Key(a), Self::Key(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for SortKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// `KeyParser` (`core:src/script/descriptor.cpp:2264-2371`).
struct KeyParser<'a, 'b> {
    source: Source<'a, 'b>,
    kind: MiniscriptContext,
    /// Each key with its multipath branches.
    keys: Vec<Vec<KeyExpr>>,
    /// `m_key_parsing_error`.
    error: Option<Message>,
    /// What the keys are compared by. It is made when they are first compared, when all are read: a private key that comes
    /// late in the text may be what an early one is derived with.
    order: OnceCell<Vec<SortKey>>,
}

impl<'a, 'b> KeyParser<'a, 'b> {
    fn new(source: Source<'a, 'b>, kind: MiniscriptContext) -> Self {
        Self {
            source,
            kind,
            keys: Vec::new(),
            error: None,
            order: OnceCell::new(),
        }
    }

    /// `ParseContext`.
    fn context(&self) -> Context {
        match self.kind {
            MiniscriptContext::P2wsh => Context::P2wsh,
            MiniscriptContext::Tapscript => Context::P2tr,
        }
    }

    fn push(&mut self, keys: Vec<KeyExpr>) -> Option<u32> {
        let index = u32::try_from(self.keys.len()).ok()?;
        self.keys.push(keys);
        Some(index)
    }

    /// The part of `KeyCompare` that is about one key (`core:src/script/descriptor.cpp:2287-2302`).
    fn sort_key(&self, key: &KeyExpr) -> SortKey {
        let provider: &dyn SigningProvider = match &self.source {
            Source::Text(parser) => &*parser.out,
            Source::Script(provider) => *provider,
        };
        let mut caches = Caches {
            read: None,
            write: None,
        };
        match key.pub_key(0, provider, &mut FlatSigningProvider::new(), &mut caches) {
            Some(key) => SortKey::Key(key),
            None => SortKey::Text(self.text(key).into_secret()),
        }
    }

    fn text(&self, key: &KeyExpr) -> Text {
        match &self.source {
            Source::Text(parser) => key.to_text(parser.params, KeyTextType::Public),
            // Not reached: a key of a script is a fixed one, which has no chain's prefix and can always be derived.
            Source::Script(_) => Text::new(),
        }
    }
}

/// The first branch of each key.
fn first_branch(keys: &[Vec<KeyExpr>]) -> impl Iterator<Item = &KeyExpr> {
    keys.iter().filter_map(|branches| branches.first())
}

fn at<T>(list: &[T], key: u32) -> Option<&T> {
    list.get(usize::try_from(key).ok()?)
}

impl rbw_miniscript::Context for KeyParser<'_, '_> {
    type Key = u32;

    fn ms_context(&self) -> MiniscriptContext {
        self.kind
    }

    /// `KeyCompare` (`core:src/script/descriptor.cpp:2287-2302`).
    fn key_compare(&self, a: &u32, b: &u32) -> bool {
        let order = self.order.get_or_init(|| {
            first_branch(&self.keys)
                .map(|key| self.sort_key(key))
                .collect()
        });
        at(order, *a) < at(order, *b)
    }
}

impl FromStringContext for KeyParser<'_, '_> {
    /// `FromString` (`core:src/script/descriptor.cpp:2312-2320`).
    fn key_from_string(&mut self, text: &str) -> Option<u32> {
        let context = self.context();
        let Source::Text(parser) = &mut self.source else {
            return None;
        };
        match parser.pub_key(text, context) {
            Ok(keys) => self.push(keys),
            Err(error) => {
                self.error = Some(error);
                None
            }
        }
    }
}

impl FromScriptContext for KeyParser<'_, '_> {
    /// `FromPKBytes` (`core:src/script/descriptor.cpp:2327-2348`).
    fn key_from_pk_bytes(&mut self, bytes: &[u8]) -> Option<u32> {
        let Source::Script(provider) = &self.source else {
            return None;
        };
        let key = match self.kind {
            MiniscriptContext::Tapscript => {
                let key = XOnlyPubKey(<[u8; 32]>::try_from(bytes).ok()?);
                infer_x_only_pub_key(&key, *provider)
            }
            MiniscriptContext::P2wsh => {
                infer_pub_key(PubKey::from_slice(bytes), Context::P2wsh, *provider)?
            }
        };
        self.push(vec![key])
    }

    /// `FromPKHBytes` (`core:src/script/descriptor.cpp:2350-2366`).
    fn key_from_pkh_bytes(&mut self, hash: &[u8]) -> Option<u32> {
        let Source::Script(provider) = &self.source else {
            return None;
        };
        let key = infer_key_hash(hash, self.context(), *provider)?;
        self.push(vec![key])
    }
}

impl ToStringContext for KeyParser<'_, '_> {
    type Key = u32;

    /// `ToString` (`core:src/script/descriptor.cpp:2322-2325`).
    fn write_key(&self, key: &u32, out: &mut dyn FnMut(&str)) -> Option<bool> {
        out(self.text(at(&self.keys, *key)?.first()?).as_str());
        Some(false)
    }
}

/// The kind of script of a context.
fn kind_of(context: Context) -> MiniscriptContext {
    match context {
        Context::P2wsh => MiniscriptContext::P2wsh,
        _ => MiniscriptContext::Tapscript,
    }
}

/// The miniscript branch of `ParseScript` (`core:src/script/descriptor.cpp:2714-2786`): `None` for a text that is no miniscript. It is
/// come to in every context, and refuses a miniscript outside of `wsh()` and `tr()` only after it has read it.
pub(crate) fn parse(
    parser: &mut Parser<'_>,
    text: &str,
    context: Context,
) -> Result<Option<Vec<Node>>, ParseError> {
    let mut keys = KeyParser::new(Source::Text(parser), kind_of(context));
    let parsed = rbw_miniscript::from_string(text, &mut keys);
    if let Some(error) = keys.error.take().filter(|error| !error.is_empty()) {
        return Err(error.into());
    }
    let Some(miniscript) = parsed else {
        return Ok(None);
    };
    if !matches!(context, Context::P2wsh | Context::P2tr) {
        return Err("Miniscript expressions can only be used in wsh or tr.".into());
    }
    if !miniscript.is_sane() || miniscript.is_not_satisfiable() {
        return Err(insane(&miniscript, &keys));
    }
    // A miniscript that is sane has a key, which Core checks.
    let Some(count) = keys.keys.iter().map(Vec::len).max() else {
        return Ok(None);
    };
    let Some(lists) = branches(std::mem::take(&mut keys.keys), count) else {
        return Err("Miniscript: Multipath derivation paths have mismatched lengths".into());
    };
    Ok(Some(
        lists
            .into_iter()
            .map(|keys| Node::of_keys(Kind::Miniscript(Box::new(miniscript.clone())), keys))
            .collect(),
    ))
}

/// The error text for a miniscript that is not sane or not satisfiable (`core:src/script/descriptor.cpp:2728-2754`).
fn insane(miniscript: &Miniscript, keys: &KeyParser<'_, '_>) -> ParseError {
    let node = miniscript.find_insane_sub().unwrap_or(miniscript);
    let mut text = Text::new();
    // Each key has a text, so this is whole.
    let _ = node.write_string(keys, &mut |piece| text.push(piece));
    if !node.is_valid() {
        text.push(" is invalid");
    } else if !miniscript.is_sane() {
        text.push(" is not sane");
        if !node.is_non_malleable() {
            text.push(": malleable witnesses exist");
        } else if std::ptr::eq(node, miniscript) && !node.needs_signature() {
            text.push(": witnesses without signature exist");
        } else if !node.check_time_locks_mix() {
            text.push(": contains mixes of timelocks expressed in blocks and seconds");
        } else if !node.check_duplicate_key() {
            text.push(": contains duplicate public keys");
        } else if !node.valid_satisfactions() {
            text.push(": needs witnesses that may exceed resource limits");
        }
    } else {
        text.push(" is not satisfiable");
    }
    ParseError::Invalid(text.into_secret())
}

/// The miniscript branch of `InferScript` (`core:src/script/descriptor.cpp:2928-2941`): `None` for a script that is no miniscript, and
/// for one that is not sane.
pub(crate) fn infer(
    script: &Script,
    context: Context,
    provider: &dyn SigningProvider,
) -> Option<Node> {
    let mut keys = KeyParser::new(Source::Script(provider), kind_of(context));
    let miniscript = rbw_miniscript::from_script(script, &mut keys)?;
    if !miniscript.is_sane() {
        return None;
    }
    let keys = keys.keys.into_iter().flatten().collect();
    Some(Node::of_keys(Kind::Miniscript(Box::new(miniscript)), keys))
}

/// `ScriptMaker` (`core:src/script/descriptor.cpp:1623-1655`).
struct ScriptMaker<'a> {
    keys: &'a [PubKey],
    kind: MiniscriptContext,
}

impl ScriptMaker<'_> {
    /// The bytes of a key and their hash, which is not that of the whole key in a tapscript.
    fn key(&self, key: u32) -> Option<(Vec<u8>, [u8; 20])> {
        let key = at(self.keys, key)?;
        let bytes = match self.kind {
            MiniscriptContext::P2wsh => key.as_bytes().to_vec(),
            MiniscriptContext::Tapscript => XOnlyPubKey::from_pub_key(key)?.0.to_vec(),
        };
        let hash = hash160(&bytes);
        Some((bytes, hash))
    }
}

impl ToScriptContext for ScriptMaker<'_> {
    type Key = u32;

    fn to_pk_bytes(&self, key: &u32) -> Option<Vec<u8>> {
        self.key(*key).map(|(bytes, _)| bytes)
    }

    fn to_pkh_bytes(&self, key: &u32) -> Option<Vec<u8>> {
        self.key(*key).map(|(_, hash)| hash.to_vec())
    }
}

/// `MiniscriptDescriptor::MakeScripts` (`core:src/script/descriptor.cpp:1714-1726`).
pub(crate) fn make_script(
    miniscript: &Miniscript,
    keys: &[PubKey],
    out: &mut FlatSigningProvider,
) -> Option<Script> {
    let kind = miniscript.ms_context();
    for key in keys {
        let id = match kind {
            MiniscriptContext::P2wsh => key.id(),
            MiniscriptContext::Tapscript => KeyId(hash160(&XOnlyPubKey::from_pub_key(key)?.0)),
        };
        out.pub_keys.entry(id).or_insert(*key);
    }
    miniscript.to_script(&ScriptMaker { keys, kind })
}

/// `StringMaker` (`core:src/script/descriptor.cpp:1657-1706`).
struct StringMaker<'a> {
    keys: &'a [KeyExpr],
    print: &'a Print<'a>,
}

impl ToStringContext for StringMaker<'_> {
    type Key = u32;

    fn write_key(&self, key: &u32, out: &mut dyn FnMut(&str)) -> Option<bool> {
        let key = at(self.keys, *key)?;
        let params = self.print.params;
        let mut has_private = false;
        let text = match self.print.kind {
            // Not with `'` for the compatible text: the database ids of miniscript descriptors were made of this one.
            TextType::Public | TextType::Compat => key.to_text(params, KeyTextType::Public),
            TextType::Private => {
                let (text, private) = key.to_private_text(params, self.print.arg);
                has_private = private;
                text
            }
            TextType::Normalized => {
                key.to_normalized_text(params, self.print.arg, self.print.cache)?
            }
            TextType::Canonical => key.to_text(params, KeyTextType::Canonical),
        };
        out(text.as_str());
        Some(has_private)
    }
}

/// `MiniscriptDescriptor::ToStringHelper` (`core:src/script/descriptor.cpp:1749-1761`), answering as `Node::text` does.
pub(crate) fn text(
    miniscript: &Miniscript,
    keys: &[KeyExpr],
    print: &Print<'_>,
) -> Option<(Text, bool)> {
    let mut out = Text::new();
    let has_private = miniscript.write_string(&StringMaker { keys, print }, &mut |piece| {
        out.push(piece);
    })?;
    Some((out, has_private || print.kind != TextType::Private))
}

/// The warnings of a `MiniscriptDescriptor` (`core:src/script/descriptor.cpp:1729-1747`): `older()` with bits that have no meaning.
pub(crate) fn warnings(miniscript: &Miniscript) -> Vec<String> {
    let mut warnings = Vec::new();
    miniscript.for_each(|node| {
        let time = node.k();
        if node.fragment() != Fragment::Older
            || time & !SEQUENCE_LOCKTIME_TYPE_FLAG <= SEQUENCE_LOCKTIME_MASK
        {
            return;
        }
        warnings.push(if time & SEQUENCE_LOCKTIME_TYPE_FLAG != 0 {
            format!("time-based relative locktime: older({time}) > (65535 * 512) seconds is unsafe")
        } else {
            format!("height-based relative locktime: older({time}) > 65535 blocks is unsafe")
        });
    });
    warnings
}
