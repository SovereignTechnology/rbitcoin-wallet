//! `core:src/test/descriptor_tests.cpp`. The cases are in `descriptor_vectors`.
//!
//! Not ported: signing the scripts (`core:src/test/descriptor_tests.cpp:450-468`), which needs `ProduceSignature`. So the flags
//! `SIGNABLE` and `SIGNABLE_FAILS` are not here.

use std::collections::{BTreeMap, BTreeSet};

use rbw_coreutil::{hex_str, to_integral, try_parse_hex};
use rbw_descriptor::{
    Descriptor, DescriptorCache, ExtPubKeySet, FlatSigningProvider, OutputType, ParseError,
    ScriptId, descriptor_checksum, infer_descriptor, parse,
};
use rbw_keys::opcode::OP_CHECKMULTISIG;
use rbw_keys::params::MAIN;
use rbw_keys::{Key, KeyId, KeyOriginInfo, PubKey, Script};

use crate::descriptor_vectors::{
    CHECKS, DERIVE_HARDENED, HARDENED, INFER, MISSING_PRIVKEYS, MIXED_MUSIG, MIXED_PUBKEYS,
    MULTIPATH, MUSIG, MUSIG_DERIVATION, RANGE, UNIQUE_XPUBS, UNPARSABLE, UNSOLVABLE, UNUSED,
    XONLY_KEYS,
};

fn parse_main(text: &str, out: &mut FlatSigningProvider) -> Result<Vec<Descriptor>, ParseError> {
    parse(text, &MAIN, out, /* require_checksum */ false)
}

fn script(hex: &str) -> Script {
    Script::from(try_parse_hex(hex).unwrap())
}

/// `EqualDescriptor` (`core:src/test/descriptor_tests.cpp:59-69`): if only one has a checksum, it is ignored.
fn equal_descriptor(a: &str, b: &str) -> bool {
    fn split(text: &str) -> (&str, bool) {
        match text.split_once('#') {
            Some((body, _)) => (body, true),
            None => (text, false),
        }
    }
    let ((a_body, a_check), (b_body, b_check)) = (split(a), split(b));
    if a_check == b_check {
        a == b
    } else {
        a_body == b_body
    }
}

/// `UseHInsteadOfApostrophe` (`core:src/test/descriptor_tests.cpp:80-96`).
fn use_h(text: &str) -> String {
    let replaced = text.replace('\'', "h");
    if descriptor_checksum(&replaced).is_empty() {
        let body = &replaced[..text.len() - 9];
        return format!("{body}#{}", descriptor_checksum(body));
    }
    replaced
}

fn count_xpubs(text: &str) -> usize {
    text.matches("xpub").count()
}

/// `CountUniqueXpubs` (`core:src/test/descriptor_tests.cpp:111-121`): those with a `/` after them.
fn count_unique_xpubs(text: &str) -> usize {
    let mut found = BTreeSet::new();
    for (start, _) in text.match_indices("xpub") {
        let rest = &text[start..];
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        if rest[end..].starts_with('/') {
            found.insert(&rest[..end]);
        }
    }
    found.len()
}

fn normal(key: &PubKey, flags: u32) -> PubKey {
    if flags & XONLY_KEYS == 0 {
        return *key;
    }
    assert_eq!(key.size(), 33);
    let mut bytes = key.as_bytes().to_vec();
    bytes[0] = 2;
    PubKey::from_slice(&bytes)
}

/// `GetKeyData` (`core:src/test/descriptor_tests.cpp:125-140`).
fn key_data(provider: &FlatSigningProvider, flags: u32) -> BTreeSet<PubKey> {
    provider
        .pub_keys
        .values()
        .map(|key| normal(key, flags))
        .collect()
}

/// `GetKeyOriginData` (`core:src/test/descriptor_tests.cpp:142-169`).
fn key_origin_data(
    provider: &FlatSigningProvider,
    flags: u32,
) -> BTreeSet<(PubKey, [u8; 4], Vec<u32>)> {
    let ignored: BTreeSet<KeyId> = if flags & MUSIG == 0 {
        BTreeSet::new()
    } else {
        let participants = provider.aggregate_pub_keys.values().flatten();
        participants.map(PubKey::id).collect()
    };
    provider
        .origins
        .iter()
        .filter(|(id, _)| !ignored.contains(id))
        .map(|(_, (key, origin))| {
            let fingerprint = if flags & XONLY_KEYS == 0 {
                origin.fingerprint
            } else {
                [0; 4]
            };
            (normal(key, flags), fingerprint, origin.path.clone())
        })
        .collect()
}

fn equal_providers(a: &FlatSigningProvider, b: &FlatSigningProvider) -> bool {
    a.scripts == b.scripts
        && a.pub_keys == b.pub_keys
        && a.origins.len() == b.origins.len()
        && key_origin_data(a, 0) == key_origin_data(b, 0)
        && a.keys == b.keys
        && a.tr_trees == b.tr_trees
}

/// The arguments of `DoCheck`.
struct Case<'a> {
    what: String,
    prv: String,
    public: String,
    norm: &'a str,
    flags: u32,
    scripts: &'a [&'a [&'a str]],
    output_type: Option<OutputType>,
    compat_hash: Option<&'a str>,
    paths: &'a [&'a [u32]],
    expected_prv: Option<&'a str>,
    expected_pub: Option<&'a str>,
    index: usize,
}

/// `DoCheck` (`core:src/test/descriptor_tests.cpp:171-496`).
fn do_check(case: &Case<'_>) {
    let what = case.what.as_str();
    let flags = case.flags;
    let has = |flag: u32| flags & flag != 0;
    let mut keys_priv = FlatSigningProvider::new();
    let mut keys_pub = FlatSigningProvider::new();
    let parsed = |text: &str, out: &mut FlatSigningProvider| match parse_main(text, out) {
        Ok(list) => list.into_iter().nth(case.index).expect(what),
        Err(error) => panic!("{what}: {}", error.message()),
    };
    let parse_priv = parsed(&case.prv, &mut keys_priv);
    let parse_pub = parsed(&case.public, &mut keys_pub);

    // Sizes.
    let nontop_or_nonsolvable = !parse_priv.is_solvable() || parse_priv.output_type().is_none();
    let max_sig = parse_priv.max_satisfaction_weight(true);
    let non_max_sig = parse_priv.max_satisfaction_weight(false);
    assert!(non_max_sig <= max_sig, "{what}");
    let max_elems = parse_priv.max_satisfaction_elems();
    assert!(
        (max_sig.is_some() && non_max_sig.is_some() && max_elems.is_some())
            || nontop_or_nonsolvable,
        "{what}"
    );
    if parse_priv.is_single_type() {
        let size = i64::try_from(case.scripts[0][0].len() / 2).unwrap();
        assert_eq!(parse_priv.script_size(), Some(size), "{what}");
    }
    assert_eq!(parse_priv.output_type(), case.output_type, "{what}");
    assert_eq!(parse_pub.output_type(), case.output_type, "{what}");

    // Private keys.
    assert!(!keys_priv.keys.is_empty(), "{what}");
    assert!(keys_pub.keys.is_empty(), "{what}");
    let have_all = !has(MISSING_PRIVKEYS);
    assert_eq!(parse_priv.have_private_keys(&keys_priv), have_all, "{what}");
    assert_eq!(parse_pub.have_private_keys(&keys_priv), have_all, "{what}");
    assert!(!parse_priv.have_private_keys(&keys_pub), "{what}");
    assert!(!parse_pub.have_private_keys(&keys_pub), "{what}");

    // Public texts.
    let pub1 = parse_priv.to_string().expose().to_owned();
    let pub2 = parse_pub.to_string().expose().to_owned();
    let expected_pub = case.expected_pub.unwrap_or(&case.public);
    assert!(
        equal_descriptor(expected_pub, &pub1),
        "{what}: {expected_pub} {pub1}"
    );
    assert!(
        equal_descriptor(expected_pub, &pub2),
        "{what}: {expected_pub} {pub2}"
    );
    let canonical = use_h(expected_pub);
    for descriptor in [&parse_priv, &parse_pub] {
        let text = descriptor.to_canonical_string();
        assert!(
            equal_descriptor(text.expose(), &canonical),
            "{what}: {} {canonical}",
            text.expose()
        );
    }
    if let Some(expected) = case.compat_hash {
        for descriptor in [&parse_priv, &parse_pub] {
            let mut hash = descriptor.compat_hash();
            hash.reverse();
            assert_eq!(hex_str(&hash), expected, "{what}");
        }
    }

    // Private texts.
    let private = |descriptor: &Descriptor, provider: &FlatSigningProvider| {
        let answer = descriptor.to_private_string(provider);
        (
            answer.has_private_key,
            answer.text.unwrap().expose().to_owned(),
        )
    };
    if has(MISSING_PRIVKEYS) {
        let (success, text) = private(&parse_priv, &keys_priv);
        assert!(success, "{what}");
        assert_eq!(case.prv, text[..text.len() - 9], "{what}");
    } else {
        let expected_prv = case.expected_prv.unwrap_or(&case.prv);
        for descriptor in [&parse_priv, &parse_pub] {
            let (success, text) = private(descriptor, &keys_priv);
            assert!(success, "{what}");
            assert!(
                equal_descriptor(expected_prv, &text),
                "{what}: {expected_prv} {text}"
            );
            let (success, text) = private(descriptor, &keys_pub);
            assert!(!success, "{what}");
            assert!(equal_descriptor(expected_pub, &text), "{what}");
        }
        let mut priv_prov = FlatSigningProvider::new();
        parse_priv.expand_private(0, &keys_priv, &mut priv_prov);
        let mut pub_prov = FlatSigningProvider::new();
        parse_pub.expand_private(0, &keys_priv, &mut pub_prov);
        assert!(equal_providers(&priv_prov, &pub_prov), "{what}");
    }

    // Normalized texts.
    for descriptor in [&parse_priv, &parse_pub] {
        let text = descriptor
            .to_normalized_string(&keys_priv, None)
            .expect(what);
        assert!(
            equal_descriptor(text.expose(), case.norm),
            "{what}: {} {}",
            text.expose(),
            case.norm
        );
    }

    assert_eq!(parse_pub.is_range(), has(RANGE), "{what}");
    assert_eq!(parse_priv.is_range(), has(RANGE), "{what}");

    let key_exprs = usize::try_from(parse_pub.max_key_expr()).unwrap();
    assert_eq!(key_exprs + 1, parse_pub.key_count(), "{what}");
    assert_eq!(
        parse_pub.max_key_expr(),
        parse_priv.max_key_expr(),
        "{what}"
    );
    assert_eq!(key_exprs + 1, parse_priv.key_count(), "{what}");

    if !has(RANGE) {
        assert_eq!(case.scripts.len(), 1, "{what}");
    }
    let max = if has(RANGE) { case.scripts.len() } else { 3 };
    let mut left_paths: BTreeSet<&[u32]> = case.paths.iter().copied().collect();
    for i in 0..max {
        let expected = case.scripts[if has(RANGE) { i } else { 0 }];
        let position = u32::try_from(i).unwrap();
        for descriptor in [&parse_pub, &parse_priv] {
            check_expansion(
                case,
                descriptor,
                &parse_pub,
                &keys_priv,
                &keys_pub,
                &pub1,
                position,
                expected,
                &mut left_paths,
            );
        }
    }
    assert!(
        left_paths.is_empty(),
        "{what}: not all key paths were found"
    );
}

/// The body of `DoCheck`'s loop (`core:src/test/descriptor_tests.cpp:316-491`).
#[allow(clippy::too_many_arguments)]
fn check_expansion(
    case: &Case<'_>,
    descriptor: &Descriptor,
    parse_pub: &Descriptor,
    keys_priv: &FlatSigningProvider,
    keys_pub: &FlatSigningProvider,
    pub1: &str,
    position: u32,
    expected: &[&str],
    left_paths: &mut BTreeSet<&[u32]>,
) {
    let what = case.what.as_str();
    let flags = case.flags;
    let has = |flag: u32| flags & flag != 0;
    let key_provider = if has(HARDENED) { keys_priv } else { keys_pub };

    let mut provider = FlatSigningProvider::new();
    let mut cache = DescriptorCache::new();
    let scripts = descriptor
        .expand(position, key_provider, &mut provider, Some(&mut cache))
        .expect(what);
    assert_eq!(scripts.len(), expected.len(), "{what}");

    let mut provider_cached = FlatSigningProvider::new();
    let cached = parse_pub
        .expand_from_cache(position, &cache, &mut provider_cached)
        .expect(what);
    assert!(scripts == cached, "{what}");
    assert!(
        key_data(&provider, flags) == key_data(&provider_cached, flags),
        "{what}"
    );
    assert!(provider.scripts == provider_cached.scripts, "{what}");
    assert!(
        key_origin_data(&provider, flags) == key_origin_data(&provider_cached, flags),
        "{what}"
    );

    // Whether keys are in the cache.
    let derived = cache.all_derived();
    let parents = cache.parents();
    let mut num_xpubs = count_xpubs(pub1);
    let mut num_unique_xpubs = count_unique_xpubs(pub1);
    if has(MUSIG_DERIVATION) {
        num_xpubs += 1;
        num_unique_xpubs += 1;
    }
    let origins = &provider_cached.origins;
    let count_in = |keys: &BTreeSet<PubKey>| {
        origins
            .values()
            .filter(|(key, _)| keys.contains(key))
            .count()
    };
    if has(RANGE) && !has(DERIVE_HARDENED) {
        assert!(derived.is_empty(), "{what}");
        assert!(!parents.is_empty(), "{what}");
        let keys: BTreeSet<PubKey> = parents
            .values()
            .map(|key| key.derive(position).unwrap().pub_key)
            .collect();
        let mut count = count_in(&keys);
        if has(MUSIG_DERIVATION) {
            if !has(MIXED_MUSIG) {
                assert_eq!(count, 1, "{what}");
            }
            assert_eq!(num_xpubs, keys.len(), "{what}");
        } else {
            if has(MUSIG) {
                count += 1;
            }
            if has(MIXED_PUBKEYS) {
                assert_eq!(num_xpubs, count, "{what}");
            } else {
                assert_eq!(origins.len(), count, "{what}");
            }
        }
    } else if num_xpubs > 0 {
        assert_eq!(derived.len() + parents.len(), num_xpubs, "{what}");
        if !has(MIXED_PUBKEYS) {
            let expected = if has(UNIQUE_XPUBS) {
                num_unique_xpubs
            } else {
                num_xpubs
            };
            assert_eq!(origins.len(), expected, "{what}");
        }
        let mut keys: BTreeSet<PubKey> = derived
            .values()
            .flat_map(BTreeMap::values)
            .map(|key| key.pub_key)
            .collect();
        for key in parents.values() {
            keys.insert(key.pub_key);
            keys.insert(key.derive(position).unwrap().pub_key);
        }
        let mut count = count_in(&keys);
        if has(MUSIG_DERIVATION) && !has(MIXED_PUBKEYS) {
            assert_eq!(2 * count, keys.len(), "{what}");
            let expected = if has(UNIQUE_XPUBS) {
                num_unique_xpubs
            } else {
                num_xpubs
            };
            assert_eq!(2 * expected, keys.len(), "{what}");
        } else {
            if has(MUSIG) {
                count += 1;
            }
            if has(MIXED_PUBKEYS) {
                assert_eq!(num_xpubs, count, "{what}");
            } else {
                assert_eq!(origins.len(), count, "{what}");
            }
        }
    } else if !has(MIXED_PUBKEYS) {
        assert!(derived.is_empty() && parents.is_empty(), "{what}");
    }

    // The next position, from the same cache.
    if !has(DERIVE_HARDENED) {
        let mut provider1 = FlatSigningProvider::new();
        let scripts1 = descriptor
            .expand(position + 1, key_provider, &mut provider1, None)
            .expect(what);
        let mut provider_cached1 = FlatSigningProvider::new();
        let cached1 = parse_pub
            .expand_from_cache(position + 1, &cache, &mut provider_cached1)
            .expect(what);
        assert!(scripts1 == cached1, "{what}");
        assert!(
            key_data(&provider1, flags) == key_data(&provider_cached1, flags),
            "{what}"
        );
        assert!(provider1.scripts == provider_cached1.scripts, "{what}");
        assert!(
            key_origin_data(&provider1, flags) == key_origin_data(&provider_cached1, flags),
            "{what}"
        );
    }

    for (made, expected) in scripts.iter().zip(expected) {
        assert_eq!(&hex_str(made.as_bytes()), expected, "{what}");
        let inferred = infer_descriptor(made, &provider, &MAIN);
        assert_eq!(inferred.is_solvable(), !has(UNSOLVABLE), "{what}");
        let mut provider_inferred = FlatSigningProvider::new();
        let again = inferred
            .expand(0, &FlatSigningProvider::new(), &mut provider_inferred, None)
            .expect(what);
        assert!(again == [made.clone()], "{what}");
        let twice = infer_descriptor(made, &provider_inferred, &MAIN);
        assert_eq!(twice.is_solvable(), !has(UNSOLVABLE), "{what}");
        assert!(
            key_origin_data(&provider_inferred, flags) == key_origin_data(&provider, flags),
            "{what}"
        );
    }

    for (_, origin) in provider.origins.values() {
        assert!(
            case.paths.contains(&origin.path.as_slice()),
            "{what}: unexpected key path {:?}",
            origin.path
        );
        left_paths.remove(origin.path.as_slice());
    }
    assert_eq!(descriptor.can_self_expand(), !has(HARDENED), "{what}");
}

/// `Check` (`core:src/test/descriptor_tests.cpp:498-517`): also with `h` for `'`.
fn check(case: &Case<'_>) {
    do_check(case);
    if case.prv.contains('\'') && case.public.contains('\'') {
        do_check(&Case {
            what: format!("{} with h", case.what),
            prv: use_h(&case.prv),
            public: use_h(&case.public),
            ..*case
        });
    }
}

#[test]
fn check_all() {
    for vector in CHECKS {
        check(&Case {
            what: format!("line {}", vector.line),
            prv: vector.prv.to_owned(),
            public: vector.public.to_owned(),
            norm: vector.norm,
            flags: vector.flags,
            scripts: vector.scripts,
            output_type: vector.output_type,
            compat_hash: vector.compat_hash,
            paths: vector.paths,
            expected_prv: None,
            expected_pub: None,
            index: 0,
        });
    }
}

#[test]
fn check_multipath() {
    for vector in MULTIPATH {
        let count = vector.prvs.len();
        assert_eq!(vector.publics.len(), count);
        assert_eq!(vector.norms.len(), count);
        assert_eq!(vector.scripts.len(), count);
        assert_eq!(vector.paths.len(), count);
        for index in 0..count {
            check(&Case {
                what: format!("line {}, number {index}", vector.line),
                prv: vector.prv.to_owned(),
                public: vector.public.to_owned(),
                norm: vector.norms[index],
                flags: *vector.flags.get(index).unwrap_or(&vector.flags[0]),
                scripts: vector.scripts[index],
                output_type: vector.output_type,
                compat_hash: None,
                paths: vector.paths[index],
                expected_prv: Some(vector.prvs[index]),
                expected_pub: Some(vector.publics[index]),
                index,
            });
        }
        // Each descriptor stands alone (`core:src/test/descriptor_tests.cpp:543-555`).
        let mut provider = FlatSigningProvider::new();
        let mut list = parse_main(vector.public, &mut provider).unwrap();
        assert_eq!(list.len(), count);
        let first = list.swap_remove(0);
        drop(list);
        assert!(!first.to_string().expose().is_empty());
        first.expand(0, &provider, &mut FlatSigningProvider::new(), None);
    }
}

#[test]
fn check_unparsable() {
    for vector in UNPARSABLE {
        // Core parses both with one error text, which the second one need not set
        // (`core:src/test/descriptor_tests.cpp:25-34`).
        let mut error = String::new();
        for text in [vector.prv, vector.public] {
            match parse_main(text, &mut FlatSigningProvider::new()) {
                Ok(_) => panic!("line {}: parsed", vector.line),
                Err(ParseError::Invalid(text)) => {
                    if !text.expose().is_empty() {
                        text.expose().clone_into(&mut error);
                    }
                }
            }
        }
        assert_eq!(error, vector.error, "line {}", vector.line);
    }
}

/// `CheckInferDescriptor` (`core:src/test/descriptor_tests.cpp:558-602`).
#[test]
fn check_infer() {
    for vector in INFER {
        let mut provider = FlatSigningProvider::new();
        for hex in vector.scripts {
            let known = script(hex);
            provider.scripts.insert(ScriptId::of(&known), known);
        }
        for (hex, origin) in vector.keys {
            let key = PubKey::from_slice(&try_parse_hex(hex).unwrap());
            provider.pub_keys.insert(key.id(), key);
            if origin.is_empty() {
                continue;
            }
            let mut elements = origin.split('/');
            let fingerprint = try_parse_hex(elements.next().unwrap()).unwrap();
            let path = elements
                .map(|element| match element.strip_suffix(['\'', 'h']) {
                    Some(number) => to_integral::<u32>(number).unwrap() | 0x8000_0000,
                    None => to_integral(element).unwrap(),
                })
                .collect();
            let origin = KeyOriginInfo {
                fingerprint: fingerprint.try_into().unwrap(),
                path,
            };
            provider.origins.insert(key.id(), (key, origin));
        }
        let inferred = infer_descriptor(&script(vector.script), &provider, &MAIN);
        assert_eq!(
            inferred.to_string().expose(),
            format!(
                "{}#{}",
                vector.descriptor,
                descriptor_checksum(vector.descriptor)
            ),
            "line {}",
            vector.line
        );
    }
}

/// `CheckInferRaw` of a multisig with a number that is not pushed by its opcode
/// (`core:src/test/descriptor_tests.cpp:36-42`, `:1081-1100`).
#[test]
fn nonminimal_multisig_is_raw() {
    let mut keys = Script::new();
    for byte in 1..=4 {
        let key = Key::from_slice(&[byte; 32], true).unwrap().pub_key();
        keys = keys.data(key.as_bytes());
    }
    let with = |head: Script, tail: Script| {
        Script::from([head.as_bytes(), keys.as_bytes(), tail.as_bytes()].concat())
    };
    let provider = FlatSigningProvider::new();
    let infer = |script: &Script| {
        let inferred = infer_descriptor(script, &provider, &MAIN);
        inferred.to_string().expose().to_owned()
    };
    let end = Script::new().int(4).op(OP_CHECKMULTISIG);
    let direct_threshold = with(Script::new().data(&[2]), end.clone());
    assert!(infer(&direct_threshold).starts_with("raw("));
    let direct_count = with(
        Script::new().int(2),
        Script::new().data(&[4]).op(OP_CHECKMULTISIG),
    );
    assert!(infer(&direct_count).starts_with("raw("));
    // With opcodes it is one.
    assert!(infer(&with(Script::new().int(2), end)).starts_with("multi(2,"));
}

/// `descriptor_literal_null_byte` (`core:src/test/descriptor_tests.cpp:1312-1319`). There is no such byte in a literal here;
/// one in the text is not good.
#[test]
fn descriptor_literal_null_byte() {
    let text = "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";
    let mut provider = FlatSigningProvider::new();
    assert_eq!(parse_main(text, &mut provider).unwrap().len(), 1);
    let error = parse_main(&format!("{text}\0"), &mut provider).unwrap_err();
    assert_eq!(error.message(), "Invalid characters in payload");
}

/// `descriptor_older_warnings` (`core:src/test/descriptor_tests.cpp:1321-1365`).
#[test]
fn older_warnings() {
    let warnings = |condition: &str| {
        let key = "0379e45b3cf75f9c5f9befd8e9506fb962f6a9d185ac87001ec44a8d3df8d4a9e3"; // gitleaks:allow (test public key)
        let text = format!("wsh(and_v(v:pk({key}),{condition}))");
        let list = parse_main(&text, &mut FlatSigningProvider::new()).unwrap();
        list[0].warnings()
    };
    assert!(warnings("older(65535)").is_empty());
    assert_eq!(
        warnings("older(65536)"),
        ["height-based relative locktime: older(65536) > 65535 blocks is unsafe"]
    );
    let time = 65536 | (1 << 22);
    assert_eq!(
        warnings(&format!("older({time})")),
        [format!(
            "time-based relative locktime: older({time}) > (65535 * 512) seconds is unsafe"
        )]
    );
    assert!(warnings("after(1000000)").is_empty());
}

/// `CheckUnused` (`core:src/test/descriptor_tests.cpp:1376-1410`).
#[test]
fn unused_descriptor() {
    for (line, prv, public) in UNUSED {
        let mut keys_priv = FlatSigningProvider::new();
        let mut keys_pub = FlatSigningProvider::new();
        let parse_priv = parse_main(prv, &mut keys_priv).unwrap().remove(0);
        let parse_pub = parse_main(public, &mut keys_pub).unwrap().remove(0);
        assert!(!keys_priv.keys.is_empty(), "line {line}");
        assert!(keys_pub.keys.is_empty(), "line {line}");
        for descriptor in [&parse_priv, &parse_pub] {
            assert_eq!(descriptor.output_type(), None, "line {line}");
            assert!(
                equal_descriptor(public, descriptor.to_string().expose()),
                "line {line}"
            );
            let mut pub_keys = BTreeSet::new();
            let mut ext_pub_keys = ExtPubKeySet::new();
            descriptor.pub_keys(&mut pub_keys, &mut ext_pub_keys);
            assert_eq!(
                pub_keys.len() + ext_pub_keys.as_slice().len(),
                1,
                "line {line}"
            );
            // Ours: no scripts, and everything else.
            assert!(!descriptor.has_scripts());
            let mut out = FlatSigningProvider::new();
            let scripts = descriptor.expand(0, &keys_priv, &mut out, None).unwrap();
            assert!(scripts.is_empty());
            assert!(equal_descriptor(
                prv,
                descriptor
                    .to_private_string(&keys_priv)
                    .text
                    .unwrap()
                    .expose()
            ));
        }
    }
}
