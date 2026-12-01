//! `core:src/test/script_standard_tests.cpp`, test by test, and the cases of `core:src/test/script_tests.cpp` that need no
//! interpreter: `script_FindAndDelete`, `script_HasValidOps`, `script_IsPushOnly_on_invalid_scripts` and
//! `script_CheckMinimalPush_boundary`.
//!
//! `script_standard_taproot_builder` is not ported (there is no `TaprootBuilder` yet, a descriptor part); the vectors of
//! `bip341_spk_test_vectors` are in `taproot.rs`.

use rbw_keys::destination::{ANCHOR_BYTES, WitnessUnknown};
use rbw_keys::hash::{hash160, sha256};
use rbw_keys::opcode::*;
use rbw_keys::script::check_minimal_push;
use rbw_keys::sighash::find_and_delete;
use rbw_keys::solver::{TxoutType, script_for_multisig, script_for_raw_pub_key, solve};
use rbw_keys::{
    Destination, Key, PubKey, Script, XOnlyPubKey, extract_destination, is_valid_destination,
    script_for_destination,
};

use crate::vectors::hex;

fn keys() -> [PubKey; 3] {
    [1, 2, 3].map(|n| Key::from_slice(&[n; 32], true).unwrap().pub_key())
}

fn push(data: &[u8]) -> Script {
    Script::new().data(data)
}

#[test]
fn dest_default_is_no_dest() {
    assert!(!is_valid_destination(&Destination::default()));
}

#[test]
fn script_standard_solver_success() {
    let keys = keys();
    let key = |i: usize| keys[i].as_bytes().to_vec();

    let s = push(&key(0)).op(OP_CHECKSIG);
    assert!(solve(&s) == (TxoutType::PubKey, vec![key(0)]));

    let id = keys[0].id().0.to_vec();
    let s = Script::new()
        .op(OP_DUP)
        .op(OP_HASH160)
        .data(&id)
        .op(OP_EQUALVERIFY)
        .op(OP_CHECKSIG);
    assert!(solve(&s) == (TxoutType::PubKeyHash, vec![id.clone()]));

    let redeem = s;
    let s = Script::new().op(OP_HASH160).data(&redeem.id()).op(OP_EQUAL);
    assert!(solve(&s) == (TxoutType::ScriptHash, vec![redeem.id().to_vec()]));

    let s = Script::new()
        .op(OP_1)
        .data(&key(0))
        .data(&key(1))
        .op(OP_2)
        .op(OP_CHECKMULTISIG);
    assert!(solve(&s) == (TxoutType::Multisig, vec![vec![1], key(0), key(1), vec![2]]));

    let s = Script::new()
        .op(OP_2)
        .data(&key(0))
        .data(&key(1))
        .data(&key(2))
        .op(OP_3)
        .op(OP_CHECKMULTISIG);
    assert!(
        solve(&s)
            == (
                TxoutType::Multisig,
                vec![vec![2], key(0), key(1), key(2), vec![3]]
            )
    );

    let s = Script::new()
        .op(OP_RETURN)
        .data(&[0])
        .data(&[75])
        .data(&[255]);
    assert!(solve(&s) == (TxoutType::NullData, vec![]));

    let s = Script::new().op(OP_0).data(&id);
    assert!(solve(&s) == (TxoutType::WitnessV0KeyHash, vec![id]));

    let hash = sha256(redeem.as_bytes());
    let s = Script::new().op(OP_0).data(&hash);
    assert!(solve(&s) == (TxoutType::WitnessV0ScriptHash, vec![hash.to_vec()]));
    assert_eq!(redeem.witness_id(), hash);

    let s = Script::new().op(OP_1).data(&[0; 32]);
    assert!(solve(&s) == (TxoutType::WitnessV1Taproot, vec![vec![0; 32]]));

    let s = Script::new().op(OP_16).data(&[1; 32]);
    assert!(solve(&s) == (TxoutType::WitnessUnknown, vec![vec![16], vec![1; 32]]));

    let s = Script::new().op(OP_1).data(&ANCHOR_BYTES);
    assert!(solve(&s) == (TxoutType::Anchor, vec![]));
    assert!(s.is_pay_to_anchor());
    assert_eq!(s.witness_program(), Some((1, ANCHOR_BYTES.as_slice())));

    let s = Script::new().op(OP_9).op(OP_ADD).op(OP_11).op(OP_EQUAL);
    assert_eq!(solve(&s).0, TxoutType::NonStandard);
}

#[test]
fn script_standard_solver_failure() {
    let [key, ..] = keys();
    let key = key.as_bytes();
    let non_standard = [
        // "TxoutType::PUBKEY with incorrectly sized pubkey"
        push(&[1; 30]).op(OP_CHECKSIG),
        // "TxoutType::PUBKEYHASH with incorrectly sized key hash"
        Script::new()
            .op(OP_DUP)
            .op(OP_HASH160)
            .data(key)
            .op(OP_EQUALVERIFY)
            .op(OP_CHECKSIG),
        // "TxoutType::SCRIPTHASH with incorrectly sized script hash"
        Script::new().op(OP_HASH160).data(&[1; 21]).op(OP_EQUAL),
        // "TxoutType::MULTISIG 0/2"
        Script::new()
            .op(OP_0)
            .data(key)
            .op(OP_1)
            .op(OP_CHECKMULTISIG),
        // "TxoutType::MULTISIG 2/1"
        Script::new()
            .op(OP_2)
            .data(key)
            .op(OP_1)
            .op(OP_CHECKMULTISIG),
        // "TxoutType::MULTISIG n = 2 with 1 pubkey"
        Script::new()
            .op(OP_1)
            .data(key)
            .op(OP_2)
            .op(OP_CHECKMULTISIG),
        // "TxoutType::MULTISIG n = 1 with 0 pubkeys"
        Script::new().op(OP_1).op(OP_1).op(OP_CHECKMULTISIG),
        // "TxoutType::NULL_DATA with other opcodes"
        Script::new().op(OP_RETURN).data(&[75]).op(OP_ADD),
        // "TxoutType::WITNESS_V0_{KEY,SCRIPT}HASH with incorrect program size"
        Script::new().op(OP_0).data(&[1; 19]),
    ];
    for (i, script) in non_standard.iter().enumerate() {
        assert_eq!(solve(script).0, TxoutType::NonStandard, "{i}");
    }
    let unknown = [
        // "TxoutType::WITNESS_V1_TAPROOT with incorrect program size"
        Script::new().op(OP_1).data(&[1; 31]),
        Script::new().op(OP_1).data(&[1; 33]),
        // "TxoutType::ANCHOR but wrong witness version"
        Script::new().op(OP_2).data(&ANCHOR_BYTES),
        // "TxoutType::ANCHOR but wrong 2-byte data push"
        Script::new().op(OP_1).data(&[0xff, 0xff]),
    ];
    for (i, script) in unknown.iter().enumerate() {
        assert_eq!(solve(script).0, TxoutType::WitnessUnknown, "{i}");
        assert!(!script.is_pay_to_anchor());
    }
}

#[test]
fn script_standard_extract_destination() {
    let [key, ..] = keys();
    let bytes = key.as_bytes();

    let s = push(bytes).op(OP_CHECKSIG);
    assert!(extract_destination(&s) == (false, Destination::PubKey(key)));

    let s = Script::new()
        .op(OP_DUP)
        .op(OP_HASH160)
        .data(&key.id().0)
        .op(OP_EQUALVERIFY)
        .op(OP_CHECKSIG);
    assert!(extract_destination(&s) == (true, Destination::pub_key_hash(&key)));

    let redeem = s;
    let s = Script::new().op(OP_HASH160).data(&redeem.id()).op(OP_EQUAL);
    assert!(extract_destination(&s) == (true, Destination::script_hash(&redeem)));

    let s = Script::new()
        .op(OP_1)
        .data(bytes)
        .op(OP_1)
        .op(OP_CHECKMULTISIG);
    assert!(extract_destination(&s) == (false, Destination::None(s.clone())));

    let s = Script::new().op(OP_RETURN).data(&[75]);
    assert!(extract_destination(&s) == (false, Destination::None(s.clone())));

    let s = Script::new().op(OP_0).data(&key.id().0);
    assert!(extract_destination(&s) == (true, Destination::WitnessV0KeyHash(hash160(bytes))));
    assert!(extract_destination(&s) == (true, Destination::witness_v0_key_hash(&key)));

    let hash = sha256(redeem.as_bytes());
    let s = Script::new().op(OP_0).data(&hash);
    assert!(extract_destination(&s) == (true, Destination::WitnessV0ScriptHash(hash)));
    assert!(extract_destination(&s) == (true, Destination::witness_v0_script_hash(&redeem)));

    let x_only = XOnlyPubKey::from_pub_key(&key).unwrap();
    let s = Script::new().op(OP_1).data(&x_only.0);
    assert!(extract_destination(&s) == (true, Destination::WitnessV1Taproot(x_only)));

    let s = Script::new().op(OP_1).data(&ANCHOR_BYTES);
    assert!(extract_destination(&s) == (true, Destination::PayToAnchor));

    let unknown = |version, program: &[u8]| {
        Destination::WitnessUnknown(WitnessUnknown::new(version, program.to_vec()).unwrap())
    };
    let s = Script::new().op(OP_1).data(bytes);
    assert!(extract_destination(&s) == (true, unknown(1, bytes)));
    let s = Script::new().op(OP_2).data(&x_only.0);
    assert!(extract_destination(&s) == (true, unknown(2, &x_only.0)));
    assert!(WitnessUnknown::new(16, vec![1, 2]).is_some());
    assert!(WitnessUnknown::new(17, vec![1, 2]).is_none());
}

#[test]
fn script_standard_get_script_for() {
    let keys = keys();
    let [key, ..] = keys;

    let expected = Script::new()
        .op(OP_DUP)
        .op(OP_HASH160)
        .data(&key.id().0)
        .op(OP_EQUALVERIFY)
        .op(OP_CHECKSIG);
    assert!(script_for_destination(&Destination::pub_key_hash(&key)) == expected);

    let redeem = expected;
    let expected = Script::new().op(OP_HASH160).data(&redeem.id()).op(OP_EQUAL);
    assert!(script_for_destination(&Destination::script_hash(&redeem)) == expected);

    assert!(script_for_destination(&Destination::default()).is_empty());

    let expected = push(key.as_bytes()).op(OP_CHECKSIG);
    assert!(script_for_raw_pub_key(&key) == expected);
    assert!(script_for_destination(&Destination::PubKey(key)) == expected);

    let expected = Script::new()
        .op(OP_2)
        .data(keys[0].as_bytes())
        .data(keys[1].as_bytes())
        .data(keys[2].as_bytes())
        .op(OP_3)
        .op(OP_CHECKMULTISIG);
    assert!(script_for_multisig(2, &keys) == expected);

    let expected = Script::new().op(OP_0).data(&key.id().0);
    assert!(
        script_for_destination(&Destination::WitnessV0KeyHash(hash160(key.as_bytes()))) == expected
    );
    assert!(script_for_destination(&Destination::witness_v0_key_hash(&key)) == expected);

    let witness_script = Script::new()
        .op(OP_1)
        .data(key.as_bytes())
        .op(OP_1)
        .op(OP_CHECKMULTISIG);
    let expected = Script::new()
        .op(OP_0)
        .data(&sha256(witness_script.as_bytes()));
    assert!(
        script_for_destination(&Destination::witness_v0_script_hash(&witness_script)) == expected
    );

    let x_only = XOnlyPubKey::from_pub_key(&key).unwrap();
    let expected = Script::new().op(OP_1).data(&x_only.0);
    assert!(script_for_destination(&Destination::WitnessV1Taproot(x_only)) == expected);

    let expected = Script::new().op(OP_1).data(&ANCHOR_BYTES);
    assert!(script_for_destination(&Destination::PayToAnchor) == expected);
}

/// The cases of `script_FindAndDelete` (`core:src/test/script_tests.cpp:1510-1617`), as bytes: the script, what is deleted,
/// what is left, and how often it was there.
const FIND_AND_DELETE: [(&str, &str, &str, usize); 18] = [
    // "delete nothing should be a no-op"
    ("5152", "", "5152", 0),
    ("515253", "52", "5153", 1),
    ("535153535453", "53", "5154", 4),
    ("0302ff03", "0302ff03", "", 1),
    ("0302ff030302ff03", "0302ff03", "", 2),
    // "FindAndDelete matches entire opcodes"
    ("0302ff030302ff03", "02", "0302ff030302ff03", 0),
    ("0302ff030302ff03", "ff", "0302ff030302ff03", 0),
    // "This is an odd edge case: strip of the push-three-bytes prefix, leaving 02ff03 which is push-two-bytes"
    ("0302ff030302ff03", "03", "02ff0302ff03", 2),
    // "Byte sequence that spans multiple opcodes", which "doesn't match 'inside' opcodes"
    ("02feed5169", "feed51", "02feed5169", 0),
    ("02feed5169", "02feed51", "69", 1),
    ("516902feed5169", "feed51", "516902feed5169", 0),
    ("516902feed5169", "02feed51", "516969", 1),
    // "FindAndDelete is single-pass"
    ("00005151", "0051", "0051", 1),
    ("000051005151", "0051", "0051", 2),
    // "End with invalid push (not enough data)...", "... can remove the invalid push"
    ("0003feed", "03feed", "00", 1),
    ("0003feed", "00", "03feed", 1),
    // Ours: nothing, and a script that is the pattern with an opcode cut short.
    ("", "51", "", 0),
    ("4c", "4c", "", 1),
];

#[test]
fn script_find_and_delete() {
    for (i, (script, pattern, expected, count)) in FIND_AND_DELETE.iter().enumerate() {
        let (result, found) =
            find_and_delete(&Script::from(hex(script)), &Script::from(hex(pattern)));
        assert_eq!(found, *count, "{i}");
        assert!(result.as_bytes() == hex(expected), "{i}");
    }
}

#[test]
fn script_has_valid_ops() {
    for (script, valid) in [
        ("76a9141234567890abcdefa1a2a3a4a5a6a7a8a9a0aaab88ac", true),
        ("76a914ff34567890abcdefa1a2a3a4a5a6a7a8a9a0aaab88ac", true),
        // "Script with OP_INVALIDOPCODE explicit", "Script with undefined opcode"
        ("ff88ac", false),
        ("88acc0", false),
    ] {
        assert_eq!(Script::from(hex(script)).has_valid_ops(), valid, "{script}");
    }
}

#[test]
fn script_is_push_only_on_invalid_scripts() {
    assert!(!Script::from(vec![1]).is_push_only());
}

#[test]
fn script_check_minimal_push_boundary() {
    let data = vec![0x42; 65535];
    assert!(check_minimal_push(&data, OP_PUSHDATA2));
    assert!(!check_minimal_push(&data, OP_PUSHDATA4));
}
