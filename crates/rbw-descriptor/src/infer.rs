//! Descriptors of scripts: `core:src/script/descriptor.cpp:2235-2262`, `:2798-2955`, `:3020-3023`.

use rbw_keys::hash::ripemd160;
use rbw_keys::opcode::OP_CHECKSIG;
use rbw_keys::solver::{TxoutType, match_multi_a, solve};
use rbw_keys::taproot::LEAF_TAPSCRIPT;
use rbw_keys::{
    AddressParams, KeyId, PubKey, Script, XOnlyPubKey, extract_destination, script_for_destination,
};

use crate::descriptor::{Descriptor, Kind, Node};
use crate::key_expr::{ConstKey, KeyExpr, OriginKey};
use crate::miniscript;
use crate::parse::Context;
use crate::signing_provider::{ScriptId, SigningProvider};
use crate::taproot::infer_taproot_tree;

/// `InferDescriptor` (`core:src/script/descriptor.cpp:3020-3023`): a descriptor of exactly this script, with what the provider
/// knows about it. An `addr()` when it knows too little, and a `raw()` for a script without an address.
pub fn infer_descriptor(
    script: &Script,
    provider: &dyn SigningProvider,
    params: &'static AddressParams,
) -> Descriptor {
    // At the top every script has an answer.
    let node = infer_script(script, Context::Top, provider)
        .unwrap_or_else(|| Node::of_nothing(Kind::Raw(script.clone())));
    Descriptor::new(params, node)
}

/// A key with the origin the provider has for it.
fn with_origin(key: ConstKey, origin: Option<rbw_keys::KeyOriginInfo>) -> KeyExpr {
    let key = KeyExpr::Const(key);
    match origin {
        Some(origin) => KeyExpr::Origin(OriginKey {
            expr_index: 0,
            origin,
            provider: Box::new(key),
            apostrophe: false,
        }),
        None => key,
    }
}

/// `InferPubkey` (`core:src/script/descriptor.cpp:2235-2251`).
pub(crate) fn infer_pub_key(
    pub_key: PubKey,
    context: Context,
    provider: &dyn SigningProvider,
) -> Option<KeyExpr> {
    if !pub_key.is_valid_non_hybrid() {
        return None;
    }
    if !matches!(context, Context::Top | Context::P2sh) && !pub_key.is_compressed() {
        return None;
    }
    let key = ConstKey {
        expr_index: 0,
        pub_key,
        x_only: false,
    };
    Some(with_origin(key, provider.get_key_origin(&pub_key.id())))
}

/// `InferXOnlyPubkey` (`core:src/script/descriptor.cpp:2253-2262`). The key may be no point.
pub(crate) fn infer_x_only_pub_key(key: &XOnlyPubKey, provider: &dyn SigningProvider) -> KeyExpr {
    let fixed = ConstKey {
        expr_index: 0,
        pub_key: key.even_pub_key(),
        x_only: true,
    };
    with_origin(fixed, provider.get_key_origin_by_x_only(key))
}

/// The key with an identifier, if the provider has one that is good in this context.
pub(crate) fn infer_key_hash(
    hash: &[u8],
    context: Context,
    provider: &dyn SigningProvider,
) -> Option<KeyExpr> {
    let id = KeyId(<[u8; 20]>::try_from(hash).ok()?);
    infer_pub_key(provider.get_pub_key(&id)?, context, provider)
}

/// `InferMultiA` (`core:src/script/descriptor.cpp:2798-2811`).
fn infer_multi_a(script: &Script, provider: &dyn SigningProvider) -> Option<Node> {
    let (threshold, keys) = match_multi_a(script)?;
    let keys = keys
        .iter()
        .map(|key| infer_x_only_pub_key(&XOnlyPubKey(*key), provider))
        .collect();
    let kind = Kind::MultiA {
        threshold,
        sorted: false,
    };
    Some(Node::of_keys(kind, keys))
}

/// The `tr()` of an output, if the provider knows its tree and each leaf has a descriptor
/// (`core:src/script/descriptor.cpp:2890-2918`).
fn infer_tr(output: &XOnlyPubKey, provider: &dyn SigningProvider) -> Option<Node> {
    let spend_data = provider.get_taproot_spend_data(output)?;
    let tree = infer_taproot_tree(&spend_data, output)?;
    let mut subs = Vec::new();
    let mut depths = Vec::new();
    for leaf in &tree {
        if leaf.leaf_version != LEAF_TAPSCRIPT {
            return None;
        }
        subs.push(infer_script(
            &Script::from(leaf.script),
            Context::P2tr,
            provider,
        )?);
        depths.push(leaf.depth);
    }
    Some(Node {
        kind: Kind::Tr { depths },
        keys: vec![infer_x_only_pub_key(&spend_data.internal_key, provider)],
        subs,
    })
}

/// `InferScript` (`core:src/script/descriptor.cpp:2813-2955`). It calls itself as the parser does: for what is in `sh()`, in
/// `wsh()`, and in a leaf.
fn infer_script(script: &Script, context: Context, provider: &dyn SigningProvider) -> Option<Node> {
    if context == Context::P2tr {
        if let [32, key @ .., OP_CHECKSIG] = script.as_bytes()
            && let Ok(key) = <[u8; 32]>::try_from(key)
        {
            let key = infer_x_only_pub_key(&XOnlyPubKey(key), provider);
            return Some(Node::of_key(Kind::Pk { x_only: true }, key));
        }
        if let Some(node) = infer_multi_a(script, provider) {
            return Some(node);
        }
    }

    let top = context == Context::Top;
    let top_or_sh = top || context == Context::P2sh;
    let not_tr = top_or_sh || context == Context::P2wsh;
    let (kind, data) = solve(script);
    let first = data.first().map(Vec::as_slice).unwrap_or_default();
    match kind {
        TxoutType::PubKey if not_tr => {
            if let Some(key) = infer_pub_key(PubKey::from_slice(first), context, provider) {
                return Some(Node::of_key(Kind::Pk { x_only: false }, key));
            }
        }
        TxoutType::PubKeyHash if not_tr => {
            if let Some(key) = infer_key_hash(first, context, provider) {
                return Some(Node::of_key(Kind::Pkh, key));
            }
        }
        TxoutType::WitnessV0KeyHash if top_or_sh => {
            if let Some(key) = infer_key_hash(first, Context::P2wpkh, provider) {
                return Some(Node::of_key(Kind::Wpkh, key));
            }
        }
        TxoutType::Multisig if not_tr => {
            let keys: Option<Vec<KeyExpr>> = data
                .get(1..data.len().saturating_sub(1))
                .unwrap_or_default()
                .iter()
                .map(|key| infer_pub_key(PubKey::from_slice(key), context, provider))
                .collect();
            if let (Some(keys), Some(&threshold)) = (keys, first.first()) {
                let kind = Kind::Multisig {
                    threshold: i32::from(threshold),
                    sorted: false,
                };
                return Some(Node::of_keys(kind, keys));
            }
        }
        TxoutType::ScriptHash if top => {
            if let Ok(id) = <[u8; 20]>::try_from(first)
                && let Some(inner) = provider.get_cscript(&ScriptId(id))
                && let Some(sub) = infer_script(&inner, Context::P2sh, provider)
            {
                return Some(Node::of_sub(Kind::Sh, sub));
            }
        }
        TxoutType::WitnessV0ScriptHash if top_or_sh => {
            if let Some(inner) = provider.get_cscript(&ScriptId(ripemd160(first)))
                && let Some(sub) = infer_script(&inner, Context::P2wsh, provider)
            {
                return Some(Node::of_sub(Kind::Wsh, sub));
            }
        }
        TxoutType::WitnessV1Taproot if top => {
            if let Ok(output) = <[u8; 32]>::try_from(first).map(XOnlyPubKey) {
                if let Some(node) = infer_tr(&output, provider) {
                    return Some(node);
                }
                // Only the output key is known.
                if output.is_fully_valid() {
                    let key = infer_x_only_pub_key(&output, provider);
                    return Some(Node::of_key(Kind::RawTr, key));
                }
            }
        }
        _ => {}
    }

    if matches!(context, Context::P2wsh | Context::P2tr)
        && let Some(node) = miniscript::infer(script, context, provider)
    {
        return Some(node);
    }
    if !top {
        return None;
    }
    let (has_address, destination) = extract_destination(script);
    if has_address && script_for_destination(&destination) == *script {
        return Some(Node::of_nothing(Kind::Address(destination)));
    }
    Some(Node::of_nothing(Kind::Raw(script.clone())))
}
