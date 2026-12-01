//! `InferDescriptor` (`core:src/script/descriptor.cpp:2798-2955`) beyond Core's own cases.

use rbw_coreutil::hex_str;
use rbw_descriptor::{FlatSigningProvider, MiniscriptNotBuilt, ScriptId, infer_descriptor};
use rbw_keys::key_io::encode_destination;
use rbw_keys::opcode::OP_CHECKSIG;
use rbw_keys::params::MAIN;
use rbw_keys::solver::script_for_multisig;
use rbw_keys::taproot::LEAF_TAPSCRIPT;
use rbw_keys::{Destination, KeyOriginInfo, Script, XOnlyPubKey, script_for_destination};

use crate::material::{body, parse_one, pub_hex, pub_key, uncompressed, x_only, x_only_hex};

fn infer(script: &Script, provider: &FlatSigningProvider) -> String {
    let inferred = infer_descriptor(script, provider, &MAIN).unwrap();
    body(inferred.to_string().expose()).to_owned()
}

fn address(destination: &Destination) -> String {
    format!("addr({})", encode_destination(destination, &MAIN))
}

/// A descriptor is inferred from what its own expansion says, and from less only as an address.
#[test]
fn round_trips() {
    let (one, two, three) = (pub_hex(1), pub_hex(2), pub_hex(3));
    let (x, y) = (x_only_hex(1), x_only_hex(2));
    for text in [
        format!("pk({one})"),
        format!("pkh({one})"),
        format!("wpkh({one})"),
        format!("sh(wpkh({one}))"),
        format!("sh(pk({one}))"),
        format!("sh(pkh({one}))"),
        format!("multi(2,{one},{two},{three})"),
        format!("sh(multi(1,{two},{one}))"),
        format!("wsh(multi(2,{one},{two}))"),
        format!("sh(wsh(multi(2,{one},{two})))"),
        format!("wsh(pk({one}))"),
        format!("wsh(pkh({one}))"),
        format!("tr({x})"),
        format!("tr({x},pk({y}))"),
        format!("tr({x},{{pk({y}),multi_a(1,{y},{x})}})"),
        format!("pkh([01234567/1/2h]{one})"),
        format!("wsh(multi(1,[01234567/1/2h]{one},[89abcdef]{two}))"),
        format!("tr([01234567/86h/0h]{x},pk([89abcdef/5]{y}))"),
    ] {
        let (descriptor, keys) = parse_one(&text);
        let mut provider = FlatSigningProvider::new();
        let scripts = descriptor.expand(0, &keys, &mut provider, None).unwrap();
        let [script] = scripts.as_slice() else {
            panic!("{text}");
        };
        // The fingerprint of a key without an origin is its own.
        let inferred = infer_descriptor(script, &provider, &MAIN).unwrap();
        let mut again = FlatSigningProvider::new();
        let empty = FlatSigningProvider::new();
        assert!(
            inferred.expand(0, &empty, &mut again, None) == Some(scripts.clone()),
            "{text}"
        );
        assert!(inferred.is_solvable(), "{text}");
        if text.contains('[') {
            assert_eq!(body(inferred.to_string().expose()), text);
        } else {
            let mut bare = provider.clone();
            bare.origins.clear();
            assert_eq!(infer(script, &bare), text);
        }
        // From nothing.
        let bare = infer(script, &FlatSigningProvider::new());
        let expected: &[&str] = if text.starts_with("pk(") {
            &["pk("]
        } else if text.starts_with("multi(") {
            &["multi("]
        } else if text.starts_with("tr(") {
            &["rawtr("]
        } else {
            &["addr("]
        };
        assert!(bare.starts_with(expected[0]), "{text}: {bare}");
    }
    // Sorting is not in the script.
    let (sorted, _) = parse_one(&format!("sh(sortedmulti(1,{two},{one},{three}))"));
    let mut provider = FlatSigningProvider::new();
    let scripts = sorted
        .expand(0, &FlatSigningProvider::new(), &mut provider, None)
        .unwrap();
    provider.origins.clear();
    assert!(infer(&scripts[0], &provider).starts_with("sh(multi(1,"));
}

#[test]
fn keys_that_are_not_allowed() {
    let long = uncompressed(1).pub_key();
    let mut provider = FlatSigningProvider::new();
    provider.pub_keys.insert(long.id(), long);
    let hex = hex_str(long.as_bytes());

    // Good at the top and in sh(), not in a witness.
    let pkh = script_for_destination(&Destination::pub_key_hash(&long));
    assert_eq!(infer(&pkh, &provider), format!("pkh({hex})"));
    provider.scripts.insert(ScriptId::of(&pkh), pkh.clone());
    let nested = script_for_destination(&Destination::script_hash(&pkh));
    assert_eq!(infer(&nested, &provider), format!("sh(pkh({hex}))"));
    let witness = Destination::witness_v0_key_hash(&long);
    assert_eq!(
        infer(&script_for_destination(&witness), &provider),
        address(&witness)
    );

    // Hybrid: the raw script, without an address.
    let mut hybrid = long.as_bytes().to_vec();
    hybrid[0] = 6 | (hybrid[64] & 1);
    let hybrid = rbw_keys::PubKey::from_slice(&hybrid);
    let script = Script::new().data(hybrid.as_bytes()).op(OP_CHECKSIG);
    assert_eq!(
        infer(&script, &provider),
        format!("raw({})", hex_str(script.as_bytes()))
    );
    let multi = script_for_multisig(1, &[pub_key(1), hybrid]);
    assert!(infer(&multi, &provider).starts_with("raw("));

    // An output key that is no point.
    let nowhere = XOnlyPubKey([0xff; 32]);
    let destination = Destination::WitnessV1Taproot(nowhere);
    assert_eq!(
        infer(&script_for_destination(&destination), &provider),
        address(&destination)
    );
    // One that is.
    let script = script_for_destination(&Destination::WitnessV1Taproot(x_only(1)));
    assert_eq!(
        infer(&script, &provider),
        format!("rawtr({})", x_only_hex(1))
    );
}

#[test]
fn without_miniscript() {
    // A witness script that is none of the known ones has no answer, as Core would read it as miniscript.
    let inner = Script::new().data(pub_key(1).as_bytes());
    let witness = script_for_destination(&Destination::witness_v0_script_hash(&inner));
    let mut provider = FlatSigningProvider::new();
    assert!(infer(&witness, &provider).starts_with("addr("));
    provider.scripts.insert(ScriptId::of(&inner), inner.clone());
    assert_eq!(
        infer_descriptor(&witness, &provider, &MAIN).err(),
        Some(MiniscriptNotBuilt)
    );
    assert_eq!(
        MiniscriptNotBuilt.to_string(),
        "Miniscript is not supported by this build"
    );
    // In sh() there is no miniscript: an address.
    let legacy = Destination::script_hash(&inner);
    assert_eq!(
        infer(&script_for_destination(&legacy), &provider),
        address(&legacy)
    );

    // A leaf that is none of the known ones, and one of another version, which Core does not read.
    let x = x_only(2);
    for (version, expected) in [(LEAF_TAPSCRIPT, None), (0xc2, Some("rawtr("))] {
        let mut builder = rbw_descriptor::TaprootBuilder::new();
        builder.add(0, inner.as_bytes(), version, true);
        let output = builder.finalize(&x).unwrap();
        let mut provider = FlatSigningProvider::new();
        provider.tr_trees.insert(output, builder);
        let script = script_for_destination(&Destination::WitnessV1Taproot(output));
        match expected {
            None => assert!(infer_descriptor(&script, &provider, &MAIN).is_err()),
            Some(start) => assert!(infer(&script, &provider).starts_with(start)),
        }
    }
}

#[test]
fn origins_are_printed_with_h() {
    let key = pub_key(4);
    let mut provider = FlatSigningProvider::new();
    provider.pub_keys.insert(key.id(), key);
    let origin = KeyOriginInfo {
        fingerprint: [0xde, 0xad, 0xbe, 0xef],
        path: vec![0x8000_0054, 0x8000_0000, 7],
    };
    provider.origins.insert(key.id(), (key, origin));
    let script = script_for_destination(&Destination::witness_v0_key_hash(&key));
    assert_eq!(
        infer(&script, &provider),
        format!("wpkh([deadbeef/84h/0h/7]{})", pub_hex(4))
    );
    let inferred = infer_descriptor(&script, &provider, &MAIN).unwrap();
    assert!(inferred.to_compat_string().expose().contains("/84'/0'/7]"));
    // Inferred keys have no numbers of their own (`core:src/script/descriptor.cpp:2245`).
    assert_eq!(inferred.max_key_expr(), 0);
    assert!(!inferred.is_range() && inferred.is_single_type());
}
