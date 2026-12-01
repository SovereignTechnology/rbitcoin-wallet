//! Taproot inputs: which path is taken, and what is put into the data.

use std::collections::BTreeMap;

use rbw_descriptor::FlatSigningProvider;
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::opcode::{OP_CHECKSIG, OP_CHECKSIGVERIFY};
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::signature_data::SignatureData;
use rbw_keys::taproot::{LEAF_TAPSCRIPT, tapleaf_hash};
use rbw_keys::taproot_builder::TaprootBuilder;
use rbw_keys::{Key, KeyOriginInfo, Script, Transaction, TxOut, XOnlyPubKey};
use rbw_sign::{SignOptions, TransactionSignatureCreator, produce_signature};

use crate::common::{coins, funding, keys, spending, verify};
use crate::support::p2sh;

fn x_only(key: &Key) -> XOnlyPubKey {
    XOnlyPubKey::from_pub_key(&key.pub_key()).unwrap()
}

fn leaf(key: &Key) -> Script {
    Script::new().data(&x_only(key).0).op(OP_CHECKSIG)
}

/// A provider with a tree, and private keys with their origins.
fn provider(builder: &TaprootBuilder, keys: &[&Key]) -> FlatSigningProvider {
    let mut provider = FlatSigningProvider::new();
    let output = builder.output_key().unwrap();
    provider.tr_trees.insert(output, builder.clone());
    for key in keys {
        let pub_key = key.pub_key();
        provider.keys.insert(pub_key.id(), (*key).clone());
        let origin = KeyOriginInfo {
            fingerprint: pub_key.id().fingerprint(),
            path: vec![7],
        };
        provider.origins.insert(pub_key.id(), (pub_key, origin));
    }
    provider
}

/// What comes of signing for a script, and whether it is complete.
fn produce(provider: &FlatSigningProvider, script: &Script) -> (bool, SignatureData, Transaction) {
    let mut data = SignatureData::default();
    let (complete, transaction) = produce_with(provider, script, &mut data);
    (complete, data, transaction)
}

fn produce_with(
    provider: &FlatSigningProvider,
    script: &Script,
    data: &mut SignatureData,
) -> (bool, Transaction) {
    let funding = funding(std::slice::from_ref(script), 1000);
    let mut transaction = spending(&funding, &[0]);
    let spent: Vec<TxOut> = funding.outputs.clone();
    let cache = PrecomputedTransactionData::new(&transaction, spent, true).unwrap();
    let options = SignOptions::new(0);
    let creator = TransactionSignatureCreator::new(&transaction, 0, 1000, Some(&cache), options);
    let complete = produce_signature(provider, &creator, script, data);
    rbw_sign::update_input(&mut transaction.inputs[0], data);
    if complete {
        assert_eq!(verify(&transaction, &coins(&funding)), [Ok(())]);
    }
    (complete, transaction)
}

/// Three leaves at depths 1, 2 and 2, with an internal key.
fn tree(internal: &Key, leaves: &[&Key; 3]) -> (TaprootBuilder, Script) {
    let mut builder = TaprootBuilder::new();
    for (depth, key) in [1, 2, 2].into_iter().zip(leaves) {
        builder.add(depth, leaf(key).as_bytes(), LEAF_TAPSCRIPT, true);
    }
    let output = builder.finalize(&x_only(internal)).unwrap();
    let script = script_for_destination(&Destination::WitnessV1Taproot(output));
    (builder, script)
}

#[test]
fn the_key_comes_first_and_then_the_smallest_script() {
    let [internal, a, b, c] = keys(0x7465);
    let (builder, script) = tree(&internal, &[&a, &b, &c]);
    let sizes = |keys: &[&Key]| {
        let (complete, data, _) = produce(&provider(&builder, keys), &script);
        assert_eq!(complete, !keys.is_empty());
        let sizes: Vec<usize> = data.script_witness.iter().map(Vec::len).collect();
        (sizes, data)
    };
    let (key_path, data) = sizes(&[&internal, &a, &b, &c]);
    assert_eq!(key_path, [64]);
    // No leaf was signed.
    assert!(data.taproot_script_sigs.is_empty());
    let (near, data) = sizes(&[&a, &b, &c]);
    assert_eq!(near, [64, 34, 33 + 32]);
    assert_eq!(data.taproot_script_sigs.len(), 3);
    let (far, data) = sizes(&[&b, &c]);
    assert_eq!(far, [64, 34, 33 + 64]);
    assert_eq!(data.taproot_script_sigs.len(), 2);
    let (nothing, data) = sizes(&[]);
    assert!(nothing.is_empty());
    assert!(data.witness && !data.complete);

    // The keys are noted with their leaves, and the internal one without any.
    let (_, data) = sizes(&[&internal, &a, &b]);
    assert_eq!(data.taproot_misc_pub_keys.len(), 1);
    let (_, data) = sizes(&[&a, &b]);
    let noted = |key: &Key| data.taproot_misc_pub_keys.get(&x_only(key));
    let (leaves, origin) = noted(&a).unwrap();
    let hash = tapleaf_hash(LEAF_TAPSCRIPT, leaf(&a).as_bytes());
    assert_eq!(leaves.iter().copied().collect::<Vec<_>>(), [hash]);
    assert_eq!(origin.path, [7]);
    assert!(noted(&internal).is_none() && noted(&c).is_none());
}

/// Signatures that are there are used, whether they are right or not; the result is checked.
#[test]
fn signatures_that_are_there() {
    let [internal, a, b, c] = keys(0x7466);
    let (builder, script) = tree(&internal, &[&a, &b, &c]);
    let (_, signed, _) = produce(&provider(&builder, &[&internal]), &script);
    let nobody = provider(&builder, &[]);
    let mut data = SignatureData {
        taproot_key_path_sig: signed.taproot_key_path_sig.clone(),
        ..SignatureData::default()
    };
    assert!(produce_with(&nobody, &script, &mut data).0);
    let mut wrong = SignatureData {
        taproot_key_path_sig: vec![1; 64],
        ..SignatureData::default()
    };
    // It is not signed again, though the key is there.
    let all = provider(&builder, &[&internal, &a]);
    assert!(!produce_with(&all, &script, &mut wrong).0);
    assert_eq!(wrong.script_witness, [vec![1; 64]]);

    let (_, signed, _) = produce(&provider(&builder, &[&b]), &script);
    let mut data = SignatureData {
        taproot_script_sigs: signed.taproot_script_sigs.clone(),
        ..SignatureData::default()
    };
    assert!(produce_with(&nobody, &script, &mut data).0);
    assert!(data.script_witness == signed.script_witness);
}

/// Leaves that are no tapscript, and scripts that are not `<key> OP_CHECKSIG`, are not satisfied. The third and the last of
/// these are miniscripts, which Core satisfies; they are not built yet.
#[test]
fn other_leaves() {
    let [internal, a] = keys(0x7467);
    let script_of = |leaf: &[u8], version: u8| {
        let mut builder = TaprootBuilder::new();
        builder.add(0, leaf, version, true);
        let output = builder.finalize(&x_only(&internal)).unwrap();
        let script = script_for_destination(&Destination::WitnessV1Taproot(output));
        (builder, script)
    };
    let verify_leaf = Script::new()
        .data(&x_only(&a).0)
        .op(OP_CHECKSIGVERIFY)
        .int(1);
    for (leaf, version, signed) in [
        (leaf(&a).as_bytes().to_vec(), LEAF_TAPSCRIPT, true),
        (leaf(&a).as_bytes().to_vec(), 0xc2, false),
        (verify_leaf.as_bytes().to_vec(), LEAF_TAPSCRIPT, false),
        (vec![], LEAF_TAPSCRIPT, false),
        (vec![0x51], LEAF_TAPSCRIPT, false),
    ] {
        let (builder, script) = script_of(&leaf, version);
        let (complete, data, _) = produce(&provider(&builder, &[&a]), &script);
        assert_eq!(complete, signed);
        assert_eq!(data.taproot_script_sigs.len(), usize::from(signed));
    }
}

/// Taproot is not inside of P2SH: the witness program is a push there, and `ProduceSignature` gives the signature in the
/// scriptSig, which does not verify.
#[test]
fn inside_of_p2sh() {
    let [internal, a, b, c] = keys(0x7468);
    let (builder, inner) = tree(&internal, &[&a, &b, &c]);
    let mut provider = provider(&builder, &[&internal]);
    let id = rbw_descriptor::ScriptId::of(&inner);
    provider.scripts.insert(id, inner.clone());
    let (complete, data, _) = produce(&provider, &p2sh(&inner));
    assert!(!complete && !data.witness);
    assert!(data.script_witness.is_empty());
    let expected = Script::new()
        .data(&data.taproot_key_path_sig)
        .data(inner.as_bytes());
    assert!(data.script_sig == expected);
}

/// A tree from the data alone, as from a PSBT: the provider knows nothing but the keys.
#[test]
fn a_tree_from_the_data() {
    let [internal, a, b, c] = keys(0x7469);
    let (builder, script) = tree(&internal, &[&a, &b, &c]);
    let mut keys_only = provider(&builder, &[&c]);
    keys_only.tr_trees = BTreeMap::new();
    let (complete, _, _) = produce(&keys_only, &script);
    assert!(!complete);
    let mut data = SignatureData {
        tr_spend_data: builder.spend_data().unwrap(),
        ..SignatureData::default()
    };
    assert!(produce_with(&keys_only, &script, &mut data).0);
    assert_eq!(data.script_witness.len(), 3);
}
