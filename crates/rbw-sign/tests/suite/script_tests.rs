//! `core:src/test/script_tests.cpp`: `script_combineSigs`, `sign_invalid_miniscript` and `sign_paytoanchor`; and the
//! signatures of `script_tests.json`, which Core's `TestBuilder` makes with the same keys and the same nonces
//! (`core:src/test/script_tests.cpp:265-310`): they come out byte for byte.
//!
//! The rest of that file is in the tests of `rbw-script` and `rbw-keys`.

use rbw_descriptor::{DummySigningProvider, FillableSigningProvider};
use rbw_json::Value;
use rbw_keys::amount::parse_amount;
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::sighash::{SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE};
use rbw_keys::signature_data::{SigPair, SignatureData};
use rbw_keys::solver::{script_for_multisig, script_for_raw_pub_key};
use rbw_keys::taproot_builder::TaprootBuilder;
use rbw_keys::{Key, PubKey, Script, Transaction, TxIn, TxOut, XOnlyPubKey};
use rbw_script::VerifyFlags;
use rbw_sign::{
    SignOptions, TransactionSignatureCreator, data_from_transaction, produce_signature,
    sign_signature,
};

use crate::common::{keystore, sign_output};
use crate::rng::Rng;
use crate::support::{
    core_key, crediting, p2pkh, p2sh, parse_script, random_key, sign_legacy, spending, verify_input,
};
use crate::vectors::{elements, hex, load, text};

/// `CombineSignatures` (`core:src/test/script_tests.cpp:1262-1270`).
fn combine(
    output: &TxOut,
    transaction: &Transaction,
    one: &SignatureData,
    other: &SignatureData,
) -> SignatureData {
    let mut data = SignatureData::default();
    data.merge(one.clone());
    data.merge(other.clone());
    let creator =
        TransactionSignatureCreator::new(transaction, 0, output.value, None, SignOptions::new(0));
    produce_signature(
        &DummySigningProvider,
        &creator,
        &output.script_pub_key,
        &mut data,
    );
    data
}

/// The steps that the single signature, its P2SH and the multisig of `script_combineSigs` have in common.
fn combine_one(
    keystore: &FillableSigningProvider,
    credit: &Transaction,
    transaction: &mut Transaction,
) -> Script {
    let output = &credit.outputs[0];
    let empty = SignatureData::default();
    assert!(sign_output(keystore, credit, transaction, SIGHASH_ALL));
    let data = data_from_transaction(transaction, 0, output).unwrap();
    assert!(data.complete);
    let combined = combine(output, transaction, &data, &empty);
    assert!(combined.script_sig == data.script_sig);
    let combined = combine(output, transaction, &empty, &data);
    assert!(combined.script_sig == data.script_sig);
    data.script_sig
}

#[test]
fn script_combine_sigs() {
    let mut rng = Rng::new(0x636f_6d62);
    let keys: [Key; 3] = std::array::from_fn(|n| random_key(&mut rng, n % 2 == 1));
    let pub_keys: Vec<PubKey> = keys.iter().map(Key::pub_key).collect();
    let mut store = keystore(&keys);

    let mut credit = crediting(&p2pkh(&pub_keys[0]), 0);
    let mut transaction = spending(&Script::new(), &[], &credit);
    let empty = SignatureData::default();
    let combined = combine(&credit.outputs[0], &transaction, &empty, &empty);
    assert!(combined.script_sig.is_empty());

    // "Single signature case". Core signs twice, to get another signature; the signer is deterministic, and it is the
    // same one.
    let first = combine_one(&store, &credit, &mut transaction);
    assert!(combine_one(&store, &credit, &mut transaction) == first);

    // "P2SH, single-signature case". Core changes the output and not what spends it.
    let single = script_for_raw_pub_key(&pub_keys[0]);
    assert!(store.add_cscript(&single));
    credit.outputs[0].script_pub_key = p2sh(&single);
    combine_one(&store, &credit, &mut transaction);

    // "Hardest case: Multisig 2-of-3"
    let multisig = script_for_multisig(2, &pub_keys);
    credit.outputs[0].script_pub_key = multisig.clone();
    assert!(store.add_cscript(&multisig));
    combine_one(&store, &credit, &mut transaction);

    // "A couple of partially-signed versions"
    let partial = |n: usize, hash_type| {
        let signature = sign_legacy(&keys[n], &multisig, &transaction, 0, hash_type);
        let mut data = SignatureData::default();
        let pair = SigPair {
            pub_key: pub_keys[n],
            signature: signature.clone(),
        };
        data.signatures.insert(pub_keys[n].id(), pair);
        (signature, data)
    };
    let (sig1, partial1) = partial(0, SIGHASH_ALL);
    let (sig2, partial2) = partial(1, SIGHASH_NONE);
    let (sig3, partial3) = partial(2, SIGHASH_SINGLE);
    let start = || Script::new().op(0);
    let partial1a = start().data(&sig1).op(0);
    let partial3c = start().data(&sig3).op(0);
    let complete12 = start().data(&sig1).data(&sig2);
    let complete13 = start().data(&sig1).data(&sig3);
    let complete23 = start().data(&sig2).data(&sig3);
    for (one, other, expected) in [
        (&partial1, &partial1, &partial1a),
        (&partial1, &partial2, &complete12),
        (&partial2, &partial1, &complete12),
        (&partial3, &partial1, &complete13),
        (&partial2, &partial3, &complete23),
        (&partial3, &partial2, &complete23),
        (&partial3, &partial3, &partial3c),
    ] {
        let combined = combine(&credit.outputs[0], &transaction, one, other);
        assert!(combined.script_sig == *expected);
    }
}

/// Core's test names the scriptSigs "not fussy about order (or even existence) of placeholders or signatures" and does not
/// use them any more. They are read here: the signature that is in one is found, whatever is around it.
#[test]
fn placeholders_do_not_matter() {
    let mut rng = Rng::new(0x7061_7274);
    let keys: [Key; 3] = std::array::from_fn(|n| random_key(&mut rng, n % 2 == 1));
    let pub_keys: Vec<PubKey> = keys.iter().map(Key::pub_key).collect();
    let multisig = script_for_multisig(2, &pub_keys);
    let credit = crediting(&multisig, 0);
    let mut transaction = spending(&Script::new(), &[], &credit);
    let signature = sign_legacy(&keys[2], &multisig, &transaction, 0, SIGHASH_ALL);
    let first = sign_legacy(&keys[0], &multisig, &transaction, 0, SIGHASH_ALL);
    let start = Script::new;
    for (script_sig, expected) in [
        (start().data(&signature), vec![2]),
        (start().op(0).op(0).data(&signature), vec![2]),
        (start().op(0).data(&signature).op(0), vec![2]),
        (start().data(&signature).op(0), vec![2]),
        (start().op(0).data(&first).op(0), vec![0]),
        // Not in the order of the keys: the second one is for a key that has been passed.
        (start().op(0).data(&signature).data(&first), vec![2]),
        (start().op(0).op(0), vec![]),
    ] {
        transaction.inputs[0].script_sig = script_sig;
        let data = data_from_transaction(&transaction, 0, &credit.outputs[0]).unwrap();
        assert!(!data.complete);
        let found: Vec<usize> = (0..3)
            .filter(|n| data.signatures.contains_key(&pub_keys[*n].id()))
            .collect();
        assert_eq!(found, expected);
    }
}

/// "Reproduction of an exception incorrectly raised when parsing a public key inside a TapMiniscript."
#[test]
fn sign_invalid_miniscript() {
    let script = hex(
        "173d36c8c9c9c9ffffffffffff0200000000021e1e37373721361818181818181e1e1e1e19000000000000000000b19292929292926b006c9b9b9292",
    );
    let mut builder = TaprootBuilder::new();
    builder.add(0, &script, 0xc0, true);
    let output = builder.finalize(&XOnlyPubKey::NUMS_H).unwrap();
    let credit = Transaction {
        outputs: vec![TxOut {
            value: 0,
            script_pub_key: script_for_destination(&Destination::WitnessV1Taproot(output)),
        }],
        ..Transaction::default()
    };
    let mut transaction = Transaction {
        inputs: vec![TxIn::default()],
        ..Transaction::default()
    };
    transaction.inputs[0].prevout.txid = credit.txid();
    let mut data = SignatureData {
        tr_spend_data: builder.spend_data().unwrap(),
        ..SignatureData::default()
    };
    let signed = sign_signature(
        &FillableSigningProvider::new(),
        &credit.outputs[0].script_pub_key,
        &mut transaction,
        0,
        0,
        SignOptions::new(i32::from(SIGHASH_ALL)),
        &mut data,
    );
    assert!(!signed);
}

/// "P2A input should be considered signed."
#[test]
fn sign_pay_to_anchor() {
    let credit = Transaction {
        outputs: vec![TxOut {
            value: 0,
            script_pub_key: script_for_destination(&Destination::PayToAnchor),
        }],
        ..Transaction::default()
    };
    let mut transaction = spending(&Script::new(), &[], &credit);
    let store = FillableSigningProvider::new();
    assert!(sign_output(&store, &credit, &mut transaction, SIGHASH_ALL));
    assert!(transaction.inputs[0].script_sig.is_empty());
    assert!(transaction.inputs[0].witness.is_empty());
}

/// A case of `script_tests.json` that is fine: the witness, the amount, the scriptSig and the scriptPubKey.
fn passing(case: &Value) -> Option<(Vec<Vec<u8>>, i64, Script, Script)> {
    let mut fields = elements(case);
    if fields.len() < 4 {
        return None;
    }
    let (mut witness, mut amount) = (Vec::new(), 0);
    if fields[0].is_array() {
        let (value, stack) = elements(&fields[0]).split_last().unwrap();
        amount = parse_amount(value.val_str().unwrap()).unwrap();
        // The witnesses of taproot cases have placeholders.
        if stack.iter().any(|element| text(element).contains('#')) {
            return None;
        }
        witness = stack.iter().map(|element| hex(text(element))).collect();
        fields = &fields[1..];
    }
    let [script_sig, script_pub_key, _, result, ..] = fields else {
        return None;
    };
    (text(result) == "OK").then(|| {
        let script_pub_key = text(script_pub_key);
        (
            witness,
            amount,
            parse_script(text(script_sig)),
            parse_script(script_pub_key),
        )
    })
}

/// A key of Core's `KeyData`, and whether its public key is compressed.
type CoreKey = (usize, bool);

/// The comments of the cases that are signed here, the keys that sign in them, and the hash type.
const SIGNED: &[(&str, &[CoreKey], u8)] = &[
    ("P2PK", &[(0, false)], 0x01),
    ("P2PKH", &[(1, true)], 0x01),
    ("P2PK anyonecanpay", &[(1, false)], 0x81),
    ("P2SH(P2PK)", &[(0, true)], 0x01),
    ("P2SH(P2PKH)", &[(0, false)], 0x01),
    ("3-of-3", &[(0, true), (1, true), (2, true)], 0x01),
    ("P2SH(2-of-3)", &[(1, true), (2, true)], 0x01),
    ("Basic P2WSH with compressed key", &[(0, true)], 0x01),
    ("Basic P2WPKH with compressed key", &[(0, true)], 0x01),
    ("Basic P2SH(P2WSH) with compressed key", &[(0, true)], 0x01),
    ("Basic P2SH(P2WPKH) with compressed key", &[(0, true)], 0x01),
    (
        "P2WSH CHECKMULTISIG with compressed keys",
        &[(0, true)],
        0x01,
    ),
    (
        "P2WSH CHECKMULTISIG with compressed keys",
        &[(1, true)],
        0x01,
    ),
    (
        "P2SH(P2WSH) CHECKMULTISIG with compressed keys",
        &[(0, true)],
        0x01,
    ),
    (
        "P2SH(P2WSH) CHECKMULTISIG with compressed keys",
        &[(1, true)],
        0x01,
    ),
    (
        "P2WSH CHECKMULTISIG with second key uncompressed and signing with the first key",
        &[(0, true)],
        0x01,
    ),
];

/// The elements that a script pushes.
fn pushes(script: &Script) -> Vec<&[u8]> {
    let mut ops = script.ops();
    std::iter::from_fn(|| ops.get_op())
        .map(|(_, data)| data)
        .collect()
}

#[test]
fn the_signatures_of_script_tests() {
    let vectors = load("script_tests.json");
    for (comment, keys, hash_type) in SIGNED {
        let keys: Vec<Key> = keys
            .iter()
            .map(|(n, compressed)| core_key(*n, *compressed))
            .collect();
        let cases: Vec<_> = elements(&vectors)
            .iter()
            .filter(|case| {
                let comment_of = elements(case).last();
                comment_of.and_then(|last| last.get_str().ok()) == Some(comment)
            })
            .filter_map(passing)
            .collect();
        // Cases of the same comment are signed with another key each.
        assert!((1..=2).contains(&cases.len()), "{comment}");
        let mut same = 0;
        for (witness, amount, script_sig, script_pub_key) in &cases {
            // The scripts that the output hides are the last elements.
            let mut store = keystore(&keys);
            for script in witness
                .last()
                .map(Vec::as_slice)
                .into_iter()
                .chain(pushes(script_sig).last().copied())
            {
                let script = Script::from(script);
                assert!(store.add_cscript(&script));
                let nested = Script::new().op(0).data(&script.witness_id());
                assert!(store.add_cscript(&nested));
            }
            let credit = crediting(script_pub_key, *amount);
            let mut transaction = spending(&Script::new(), &[], &credit);
            assert!(
                sign_output(&store, &credit, &mut transaction, *hash_type),
                "{comment}"
            );
            let verified =
                verify_input(&transaction, script_pub_key, *amount, VerifyFlags::STANDARD);
            assert_eq!(verified, Ok(()), "{comment}");
            let input = &transaction.inputs[0];
            same += usize::from(input.script_sig == *script_sig && input.witness == *witness);
        }
        assert_eq!(same, 1, "{comment}");
    }
}
