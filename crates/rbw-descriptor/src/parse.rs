//! The parser: `core:src/script/descriptor.cpp:1842-2796`, `:2994-3009`.

use std::collections::HashSet;

use rbw_coreutil::{is_hex, to_integral, try_parse_hex};
use rbw_keys::bip32::KeyOriginInfo;
use rbw_keys::key_io::{decode_destination, decode_ext_key, decode_ext_pub_key, decode_secret};
use rbw_keys::keypath::parse_key_path_element;
use rbw_keys::script::{
    MAX_PUBKEYS_PER_MULTI_A, MAX_PUBKEYS_PER_MULTISIG, MAX_SCRIPT_ELEMENT_SIZE,
};
use rbw_keys::taproot::CONTROL_MAX_NODE_COUNT;
use rbw_keys::{AddressParams, PubKey, Script, SecretString, XOnlyPubKey, is_valid_destination};
use zeroize::Zeroizing;

use crate::checksum::check_checksum;
use crate::descriptor::{Descriptor, Kind, Node};
use crate::key_expr::{Bip32Key, ConstKey, DeriveType, KeyExpr, MuSigKey, OriginKey};
use crate::miniscript;
use crate::parsing::{constant, expr, first_char, func, is_space, split_with_separator};
use crate::signing_provider::FlatSigningProvider;

/// An error text of Core's. It can quote a private key, so it is wiped.
pub(crate) type Message = Zeroizing<String>;

/// Why a text is not a descriptor.
#[derive(Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Core's `error`, byte for byte. It can be empty, and it can quote the text that was parsed, keys included.
    Invalid(SecretString),
    /// The text has an expression that Core would hand to miniscript, which is not built. It may be a valid one or not.
    Miniscript,
}

impl ParseError {
    /// The text. It can quote the descriptor, a private key with a typing error included: it belongs in the answer to the
    /// authenticated caller and nowhere else.
    pub fn message(&self) -> &str {
        match self {
            Self::Invalid(message) => message.expose(),
            Self::Miniscript => miniscript::NOT_BUILT,
        }
    }
}

impl std::fmt::Debug for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid(_) => "Invalid(<redacted>)",
            Self::Miniscript => "Miniscript",
        })
    }
}

impl From<Message> for ParseError {
    fn from(message: Message) -> Self {
        Self::Invalid(SecretString::new(message))
    }
}

impl From<String> for ParseError {
    fn from(message: String) -> Self {
        Self::from(Message::new(message))
    }
}

impl From<&str> for ParseError {
    fn from(message: &str) -> Self {
        Self::from(message.to_owned())
    }
}

fn message(text: &str) -> Message {
    Message::new(text.to_owned())
}

/// `ParseScriptContext` (`core:src/script/descriptor.cpp:1846-1853`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Context {
    /// The script is the scriptPubKey.
    Top,
    /// In `sh()`.
    P2sh,
    /// In `wpkh()`: a key and no script.
    P2wpkh,
    /// In `wsh()`.
    P2wsh,
    /// In `tr()`: the internal key or a leaf.
    P2tr,
    /// In `musig()`.
    MuSig,
}

/// `Parse` (`core:src/script/descriptor.cpp:2994-3009`): the descriptors of a text, more than one for a text with multipath
/// steps. The private keys in the text are put into `out`, also when the rest of it is not good. A checksum must be right
/// where there is one.
pub fn parse(
    descriptor: &str,
    params: &'static AddressParams,
    out: &mut FlatSigningProvider,
    require_checksum: bool,
) -> Result<Vec<Descriptor>, ParseError> {
    let (mut text, _checksum) = check_checksum(descriptor, require_checksum)?;
    let mut parser = Parser {
        params,
        out,
        key_index: 0,
    };
    let nodes = parser.script(&mut text, Context::Top)?;
    if !text.is_empty() {
        // Core sets no text.
        return Err("".into());
    }
    Ok(nodes
        .into_iter()
        .map(|node| Descriptor::new(params, node))
        .collect())
}

/// What the functions of Core's parser pass on.
struct Parser<'a> {
    params: &'static AddressParams,
    out: &'a mut FlatSigningProvider,
    /// `key_exp_index`: the number of the next key expression.
    key_index: u32,
}

/// What `ParseKeyPath` gives: one path, or one for each value of a multipath step.
struct KeyPaths {
    paths: Vec<Vec<u32>>,
    has_hardened: bool,
}

/// `ParseKeyPath` (`core:src/script/descriptor.cpp:1866-1943`). The first element is the key and is not looked at.
/// `apostrophe` is changed only by a hardened step: the last one says how all are printed.
fn key_paths(
    split: &[&str],
    apostrophe: &mut bool,
    allow_multipath: bool,
) -> Result<KeyPaths, Message> {
    let mut has_hardened = false;
    let mut element = |text: &str| -> Result<u32, Message> {
        let parsed = parse_key_path_element(text)?;
        if parsed.is_hardened {
            has_hardened = true;
            *apostrophe = text.ends_with('\'');
        }
        Ok(parsed.child_number())
    };
    let mut path = Vec::new();
    let mut substitutes: Option<(usize, Vec<u32>)> = None;
    for &text in split.iter().skip(1) {
        let multipath = text
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'));
        let Some(multipath) = multipath else {
            path.push(element(text)?);
            continue;
        };
        if !allow_multipath {
            return Err(Message::new(format!(
                "Key path value '{text}' specifies multipath in a section where multipath is not allowed"
            )));
        }
        if substitutes.is_some() {
            return Err(message("Multiple multipath key path specifiers found"));
        }
        let numbers: Vec<&str> = multipath.split(';').collect();
        if numbers.len() < 2 {
            return Err(message(
                "Multipath key path specifiers must have at least two items",
            ));
        }
        let mut seen = HashSet::new();
        let mut values = Vec::new();
        for number in numbers {
            let value = element(number)?;
            if !seen.insert(value) {
                return Err(Message::new(format!(
                    "Duplicated key path value {value} in multipath specifier"
                )));
            }
            values.push(value);
        }
        substitutes = Some((path.len(), values));
        // The place of the multipath step.
        path.push(0);
    }
    let paths = match substitutes {
        None => vec![path],
        Some((place, values)) => values
            .into_iter()
            .map(|value| {
                let mut branch = path.clone();
                if let Some(step) = branch.get_mut(place) {
                    *step = value;
                }
                branch
            })
            .collect(),
    };
    Ok(KeyPaths {
        paths,
        has_hardened,
    })
}

/// `ParseDeriveType` (`core:src/script/descriptor.cpp:1951-1963`): takes a wildcard from the end. `apostrophe` is changed only
/// by a hardened one.
fn derive_type(split: &mut Vec<&str>, apostrophe: &mut bool) -> DeriveType {
    let found = match split.last() {
        Some(&"*") => DeriveType::Unhardened,
        Some(&"*'") => {
            *apostrophe = true;
            DeriveType::Hardened
        }
        Some(&"*h") => {
            *apostrophe = false;
            DeriveType::Hardened
        }
        _ => return DeriveType::Fixed,
    };
    split.pop();
    found
}

/// Turns lists, one for each argument with one entry or with `count`, into `count` lists of one entry for each argument. An
/// only entry is in all of them. `None` when a list has another length.
fn branches<T: Clone>(arguments: Vec<Vec<T>>, count: usize) -> Option<Vec<Vec<T>>> {
    let mut out: Vec<Vec<T>> = Vec::new();
    out.resize_with(count, || Vec::with_capacity(arguments.len()));
    for argument in arguments {
        if let [single] = argument.as_slice() {
            for branch in &mut out {
                branch.push(single.clone());
            }
        } else if argument.len() == count {
            for (branch, entry) in out.iter_mut().zip(argument) {
                branch.push(entry);
            }
        } else {
            return None;
        }
    }
    Some(out)
}

impl Parser<'_> {
    /// Counts a key expression: its number.
    fn next_index(&mut self) -> u32 {
        let index = self.key_index;
        self.key_index = self.key_index.saturating_add(1);
        index
    }

    /// `ParsePubkeyInner` (`core:src/script/descriptor.cpp:1965-2042`): a key without an origin. The list is never empty.
    fn pub_key_inner(
        &mut self,
        text: &str,
        context: Context,
        apostrophe: &mut bool,
    ) -> Result<Vec<KeyExpr>, Message> {
        let permit_uncompressed = matches!(context, Context::Top | Context::P2sh);
        let mut split: Vec<&str> = text.split('/').collect();
        let key = split.first().copied().unwrap_or_default();
        let (Some(first), Some(last)) = (key.bytes().next(), key.bytes().last()) else {
            return Err(message("No key provided"));
        };
        if is_space(first) || is_space(last) {
            return Err(Message::new(format!(
                "Key '{key}' is invalid due to whitespace"
            )));
        }
        if split.len() == 1 {
            if is_hex(key) {
                let fixed = hex_key(key, context, permit_uncompressed)?;
                return Ok(vec![KeyExpr::Const(ConstKey {
                    expr_index: self.next_index(),
                    ..fixed
                })]);
            }
            if let Some(private) = decode_secret(key, self.params) {
                if !permit_uncompressed && !private.is_compressed() {
                    return Err(message("Uncompressed keys are not allowed"));
                }
                let pub_key = private.pub_key();
                self.out.keys.entry(pub_key.id()).or_insert(private);
                return Ok(vec![KeyExpr::Const(ConstKey {
                    expr_index: self.next_index(),
                    pub_key,
                    x_only: context == Context::P2tr,
                })]);
            }
        }
        let private = decode_ext_key(key, self.params);
        let root = match &private {
            Some(private) => Some(private.neuter()),
            None => decode_ext_pub_key(key, self.params),
        };
        let Some(root) = root else {
            return Err(Message::new(format!("key '{key}' is not valid")));
        };
        let derive = derive_type(&mut split, apostrophe);
        let found = key_paths(&split, apostrophe, /* allow_multipath */ true)?;
        if let Some(private) = private {
            self.out
                .keys
                .entry(root.pub_key.id())
                .or_insert(private.key);
        }
        let expr_index = self.next_index();
        Ok(found
            .paths
            .into_iter()
            .map(|path| {
                KeyExpr::Bip32(Bip32Key {
                    expr_index,
                    root: root.clone(),
                    path,
                    derive,
                    apostrophe: *apostrophe,
                })
            })
            .collect())
    }

    /// `ParsePubkey` (`core:src/script/descriptor.cpp:2044-2233`): a key expression. The list is never empty, and has more than
    /// one entry for a multipath one.
    fn pub_key(&mut self, text: &str, context: Context) -> Result<Vec<KeyExpr>, Message> {
        if text.starts_with("musig(") {
            return self.musig(text, context);
        }
        let mut parts = text.split(']');
        let before = parts.next().unwrap_or_default();
        let after = parts.next();
        if parts.next().is_some() {
            return Err(message("Multiple ']' characters found for a single pubkey"));
        }
        // Set by a hardened step of the origin, the wildcard or the path, in this order.
        let mut apostrophe = false;
        let Some(inner) = after else {
            return self.pub_key_inner(before, context, &mut apostrophe);
        };
        let Some(origin) = before.strip_prefix('[') else {
            // With nothing before it, the separator is what was found.
            let found = before.chars().next().unwrap_or(']');
            return Err(Message::new(format!(
                "Key origin start '[ character expected but not found, got '{found}' instead"
            )));
        };
        let split: Vec<&str> = origin.split('/').collect();
        let fingerprint = split.first().copied().unwrap_or_default();
        if fingerprint.len() != 8 {
            return Err(Message::new(format!(
                "Fingerprint is not 4 bytes ({} characters instead of 8 characters)",
                fingerprint.len()
            )));
        }
        let bytes = if is_hex(fingerprint) {
            try_parse_hex(fingerprint).and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        } else {
            None
        };
        let Some(bytes) = bytes else {
            return Err(Message::new(format!(
                "Fingerprint '{fingerprint}' is not hex"
            )));
        };
        let found = key_paths(&split, &mut apostrophe, /* allow_multipath */ false)?;
        let origin = KeyOriginInfo {
            fingerprint: bytes,
            path: found.paths.into_iter().next().unwrap_or_default(),
        };
        let providers = self.pub_key_inner(inner, context, &mut apostrophe)?;
        Ok(providers
            .into_iter()
            .map(|provider| {
                KeyExpr::Origin(OriginKey {
                    expr_index: provider.expr_index(),
                    origin: origin.clone(),
                    provider: Box::new(provider),
                    apostrophe,
                })
            })
            .collect())
    }

    /// The `musig()` part of `ParsePubkey` (`core:src/script/descriptor.cpp:2052-2191`).
    fn musig(&mut self, text: &str, context: Context) -> Result<Vec<KeyExpr>, Message> {
        if context != Context::P2tr {
            return Err(message("musig() is only allowed in tr() and rawtr()"));
        }
        let pieces = split_with_separator(text, ')');
        if pieces.len() > 2 {
            return Err(message("Too many ')' in musig() expression"));
        }
        let mut inside = pieces.first().copied().unwrap_or_default();
        if !func(&mut inside, "musig") {
            return Err(message("Invalid musig() expression"));
        }
        let mut providers: Vec<Vec<KeyExpr>> = Vec::new();
        while !inside.is_empty() {
            if !providers.is_empty() && !constant(&mut inside, ",") {
                return Err(Message::new(format!(
                    "musig(): expected ',', got '{}'",
                    first_char(inside)
                )));
            }
            let argument = expr(&mut inside);
            let keys = self
                .pub_key(argument, Context::MuSig)
                .map_err(|error| prefixed("musig(): ", &error))?;
            providers.push(keys);
        }
        if providers.is_empty() {
            return Err(message("musig(): Must contain key expressions"));
        }
        let first_keys = || providers.iter().filter_map(|keys| keys.first());
        let any_ranged = first_keys().any(KeyExpr::is_range);
        let all_bip32 = first_keys().all(KeyExpr::is_bip32);
        let participant_count = providers.iter().map(Vec::len).max().unwrap_or(0);

        // What follows the parenthesis and does not begin with `/` is ignored, as in Core.
        let mut derive = DeriveType::Fixed;
        let mut paths = vec![Vec::new()];
        if let Some(after) = pieces.get(1)
            && after.starts_with('/')
        {
            if !all_bip32 {
                return Err(message(
                    "musig(): derivation requires all participants to be xpubs or xprvs",
                ));
            }
            if any_ranged {
                return Err(message(
                    "musig(): Cannot have ranged participant keys if musig() also has derivation",
                ));
            }
            let mut ignored = false;
            let mut split: Vec<&str> = after.split('/').collect();
            derive = derive_type(&mut split, &mut ignored);
            if derive == DeriveType::Hardened {
                return Err(message("musig(): Cannot have hardened child derivation"));
            }
            let found = key_paths(&split, &mut ignored, /* allow_multipath */ true)
                .map_err(|error| prefixed("musig(): ", &error))?;
            if found.has_hardened {
                return Err(message("musig(): cannot have hardened derivation steps"));
            }
            paths = found.paths;
        }

        if participant_count > 1 && paths.len() > 1 {
            return Err(message(
                "musig(): Cannot have multipath participant keys if musig() is also multipath",
            ));
        }
        let count = participant_count.max(paths.len());
        let Some(participants) = branches(providers, count) else {
            return Err(message(
                "musig(): Multipath derivation paths have mismatched lengths",
            ));
        };
        // Counted after its participants.
        let expr_index = self.next_index();
        let only_path = paths.first().cloned().unwrap_or_default();
        let mut paths = paths.into_iter();
        Ok(participants
            .into_iter()
            .map(|participants| {
                KeyExpr::MuSig(MuSigKey {
                    expr_index,
                    participants,
                    path: paths.next().unwrap_or_else(|| only_path.clone()),
                    derive,
                })
            })
            .collect())
    }

    /// A key expression as the only argument of a function whose name is put before its error.
    fn key_of(
        &mut self,
        text: &str,
        context: Context,
        prefix: &str,
        kind: &Kind,
    ) -> Result<Vec<Node>, ParseError> {
        let keys = self
            .pub_key(text, context)
            .map_err(|error| prefixed(prefix, &error))?;
        Ok(keys
            .into_iter()
            .map(|key| Node::of_key(kind.clone(), key))
            .collect())
    }

    /// `ParseScript` (`core:src/script/descriptor.cpp:2373-2796`). It calls itself only for `sh()` and `wsh()` at the top, for
    /// `wsh()` in `sh()`, and for the leaves of `tr()`.
    fn script(&mut self, text: &mut &str, context: Context) -> Result<Vec<Node>, ParseError> {
        let top = context == Context::Top;
        let top_or_sh = top || context == Context::P2sh;
        let not_tr = top_or_sh || context == Context::P2wsh;
        let mut inside = expr(text);
        if func(&mut inside, "pk") {
            let x_only = context == Context::P2tr;
            return self.key_of(inside, context, "pk(): ", &Kind::Pk { x_only });
        }
        if not_tr && func(&mut inside, "pkh") {
            return self.key_of(inside, context, "pkh(): ", &Kind::Pkh);
        }
        if func(&mut inside, "combo") {
            if !top {
                return Err("Can only have combo() at top level".into());
            }
            return self.key_of(inside, context, "combo(): ", &Kind::Combo);
        }
        for (name, sorted) in [("multi", false), ("sortedmulti", true)] {
            if func(&mut inside, name) {
                if !not_tr {
                    return Err(
                        "Can only have multi/sortedmulti at top level, in sh(), or in wsh()".into(),
                    );
                }
                return self.multi(inside, context, sorted);
            }
        }
        for (name, sorted) in [("multi_a", false), ("sortedmulti_a", true)] {
            if func(&mut inside, name) {
                if context != Context::P2tr {
                    return Err("Can only have multi_a/sortedmulti_a inside tr()".into());
                }
                return self.multi(inside, context, sorted);
            }
        }
        if func(&mut inside, "wpkh") {
            if !top_or_sh {
                return Err("Can only have wpkh() at top level or inside sh()".into());
            }
            return self.key_of(inside, Context::P2wpkh, "wpkh(): ", &Kind::Wpkh);
        }
        if func(&mut inside, "sh") {
            if !top {
                return Err("Can only have sh() at top level".into());
            }
            return self.wrapped(inside, Context::P2sh, &Kind::Sh);
        }
        if func(&mut inside, "wsh") {
            if !top_or_sh {
                return Err("Can only have wsh() at top level or inside sh()".into());
            }
            return self.wrapped(inside, Context::P2wsh, &Kind::Wsh);
        }
        if func(&mut inside, "addr") {
            if !top {
                return Err("Can only have addr() at top level".into());
            }
            return match decode_destination(inside, self.params) {
                Ok(destination) if is_valid_destination(&destination) => {
                    Ok(vec![Node::of_nothing(Kind::Address(destination))])
                }
                _ => Err("Address is not valid".into()),
            };
        }
        if func(&mut inside, "tr") {
            if !top {
                return Err("Can only have tr at top level".into());
            }
            return self.tr(inside);
        }
        if func(&mut inside, "rawtr") {
            if !top {
                return Err("Can only have rawtr at top level".into());
            }
            let argument = expr(&mut inside);
            if !inside.is_empty() {
                return Err("rawtr(): only one key expected.".into());
            }
            return self.key_of(argument, Context::P2tr, "rawtr(): ", &Kind::RawTr);
        }
        if func(&mut inside, "unused") {
            if !top {
                return Err("Can only have unused at top level".into());
            }
            let argument = expr(&mut inside);
            if !inside.is_empty() {
                return Err("unused(): only one key expected".into());
            }
            // No prefix here.
            let nodes = self.key_of(argument, context, "", &Kind::Unused)?;
            if nodes
                .iter()
                .any(|node| node.keys.iter().any(KeyExpr::is_range))
            {
                return Err("unused(): key cannot be ranged".into());
            }
            return Ok(nodes);
        }
        if func(&mut inside, "raw") {
            if !top {
                return Err("Can only have raw() at top level".into());
            }
            return match try_parse_hex(inside) {
                Some(bytes) if is_hex(inside) => {
                    Ok(vec![Node::of_nothing(Kind::Raw(Script::from(bytes)))])
                }
                _ => Err("Raw script is not hex".into()),
            };
        }
        if let Some(nodes) = miniscript::parse(inside, context)? {
            return Ok(nodes);
        }
        match context {
            Context::P2sh => Err("A function is needed within P2SH".into()),
            Context::P2wsh => Err("A function is needed within P2WSH".into()),
            _ => Err(format!("'{inside}' is not a valid descriptor function").into()),
        }
    }

    /// The scripts in `sh()` and `wsh()` (`core:src/script/descriptor.cpp:2525-2548`).
    fn wrapped(
        &mut self,
        mut inside: &str,
        context: Context,
        kind: &Kind,
    ) -> Result<Vec<Node>, ParseError> {
        let nodes = self.script(&mut inside, context)?;
        if !inside.is_empty() {
            // Core sets no text.
            return Err("".into());
        }
        Ok(nodes
            .into_iter()
            .map(|node| Node::of_sub(kind.clone(), node))
            .collect())
    }

    /// `multi()`, `sortedmulti()`, `multi_a()` and `sortedmulti_a()` (`core:src/script/descriptor.cpp:2421-2503`). The last two
    /// are those in `tr()`.
    fn multi(
        &mut self,
        mut inside: &str,
        context: Context,
        sorted: bool,
    ) -> Result<Vec<Node>, ParseError> {
        let is_multi_a = context == Context::P2tr;
        let text = expr(&mut inside);
        let Some(threshold) = to_integral::<u32>(text) else {
            return Err(format!("Multi threshold '{text}' is not valid").into());
        };
        let mut script_size = 0usize;
        let mut providers: Vec<Vec<KeyExpr>> = Vec::new();
        while !inside.is_empty() {
            if !constant(&mut inside, ",") {
                return Err(format!("Multi: expected ',', got '{}'", first_char(inside)).into());
            }
            let argument = expr(&mut inside);
            let keys = self
                .pub_key(argument, context)
                .map_err(|error| prefixed("Multi: ", &error))?;
            let size = keys.first().map_or(0, KeyExpr::size);
            script_size = script_size.saturating_add(size).saturating_add(1);
            providers.push(keys);
        }
        let count = providers.len();
        let (name, max) = if is_multi_a {
            ("multi_a", MAX_PUBKEYS_PER_MULTI_A)
        } else {
            (
                "multisig",
                usize::try_from(MAX_PUBKEYS_PER_MULTISIG).unwrap_or(0),
            )
        };
        if count == 0 || count > max {
            return Err(format!(
                "Cannot have {count} keys in {name}; must have between 1 and {max} keys, inclusive"
            )
            .into());
        }
        if threshold < 1 {
            return Err(
                format!("Multisig threshold cannot be {threshold}, must be at least 1").into(),
            );
        }
        let threshold = match i32::try_from(threshold) {
            Ok(value) if usize::try_from(threshold).is_ok_and(|value| value <= count) => value,
            _ => {
                return Err(format!(
                    "Multisig threshold cannot be larger than the number of keys; threshold is {threshold} but only {count} keys specified"
                )
                .into());
            }
        };
        if context == Context::Top && count > 3 {
            return Err(format!(
                "Cannot have {count} pubkeys in bare multisig; only at most 3 pubkeys"
            )
            .into());
        }
        let script_size = script_size.saturating_add(3);
        if context == Context::P2sh && script_size > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(format!(
                "P2SH script is too large, {script_size} bytes is larger than {MAX_SCRIPT_ELEMENT_SIZE} bytes"
            )
            .into());
        }
        let branch_count = providers.iter().map(Vec::len).max().unwrap_or(0);
        let Some(lists) = branches(providers, branch_count) else {
            return Err("multi(): Multipath derivation paths have mismatched lengths".into());
        };
        let kind = if is_multi_a {
            Kind::MultiA { threshold, sorted }
        } else {
            Kind::Multisig { threshold, sorted }
        };
        Ok(lists
            .into_iter()
            .map(|keys| Node::of_keys(kind.clone(), keys))
            .collect())
    }

    /// `tr()` (`core:src/script/descriptor.cpp:2561-2654`).
    fn tr(&mut self, mut inside: &str) -> Result<Vec<Node>, ParseError> {
        let argument = expr(&mut inside);
        let internal_keys = self
            .pub_key(argument, Context::P2tr)
            .map_err(|error| prefixed("tr(): ", &error))?;
        let mut leaves: Vec<Vec<Node>> = Vec::new();
        let mut depths: Vec<usize> = Vec::new();
        if !inside.is_empty() {
            if !constant(&mut inside, ",") {
                return Err(format!("tr: expected ',', got '{}'", first_char(inside)).into());
            }
            // The way from the top of the tree to the leaf that is next: false for left, true for right.
            let mut way: Vec<bool> = Vec::new();
            loop {
                while constant(&mut inside, "{") {
                    way.push(false);
                    if way.len() > CONTROL_MAX_NODE_COUNT {
                        return Err(format!(
                            "tr() supports at most {CONTROL_MAX_NODE_COUNT} nesting levels"
                        )
                        .into());
                    }
                }
                let mut leaf = expr(&mut inside);
                leaves.push(self.script(&mut leaf, Context::P2tr)?);
                depths.push(way.len());
                // A closing brace for every right branch that is finished with this leaf.
                while way.last() == Some(&true) {
                    if !constant(&mut inside, "}") {
                        return Err("tr(): expected '}' after script expression".into());
                    }
                    way.pop();
                }
                let Some(last) = way.last_mut() else {
                    break;
                };
                // The end of a left branch.
                if !constant(&mut inside, ",") {
                    return Err("tr(): expected ',' after script expression".into());
                }
                *last = true;
            }
            if !inside.is_empty() {
                return Err("tr(): expected ')' after script expression".into());
            }
        }
        let count = leaves
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or(0)
            .max(internal_keys.len());
        let Some(leaf_lists) = branches(leaves, count) else {
            return Err("tr(): Multipath subscripts have mismatched lengths".into());
        };
        let Some(key_lists) = branches(vec![internal_keys], count) else {
            return Err(
                "tr(): Multipath internal key mismatches multipath subscripts lengths".into(),
            );
        };
        Ok(key_lists
            .into_iter()
            .zip(leaf_lists)
            .map(|(keys, subs)| Node {
                kind: Kind::Tr {
                    depths: depths.clone(),
                },
                keys,
                subs,
            })
            .collect())
    }
}

/// `strprintf("%s%s", ...)` of an error.
fn prefixed(prefix: &str, error: &Message) -> Message {
    Message::new(format!("{prefix}{}", error.as_str()))
}

/// The key of hexadecimal digits (`core:src/script/descriptor.cpp:1981-2009`). Its number is set by the caller.
fn hex_key(text: &str, context: Context, permit_uncompressed: bool) -> Result<ConstKey, Message> {
    let data = try_parse_hex(text).unwrap_or_default();
    let pub_key = PubKey::from_slice(&data);
    if pub_key.is_valid() && !pub_key.is_valid_non_hybrid() {
        return Err(message("Hybrid public keys are not allowed"));
    }
    if pub_key.is_fully_valid() {
        if !permit_uncompressed && !pub_key.is_compressed() {
            return Err(message("Uncompressed keys are not allowed"));
        }
        return Ok(ConstKey {
            expr_index: 0,
            pub_key,
            x_only: false,
        });
    }
    if context == Context::P2tr
        && let Ok(coordinate) = <[u8; 32]>::try_from(data)
    {
        let pub_key = XOnlyPubKey(coordinate).even_pub_key();
        if pub_key.is_fully_valid() {
            return Ok(ConstKey {
                expr_index: 0,
                pub_key,
                x_only: true,
            });
        }
    }
    Err(Message::new(format!("Pubkey '{text}' is invalid")))
}
