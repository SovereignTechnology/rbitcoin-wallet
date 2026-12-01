//! Between a PSBT and `SignatureData`. The round trips are those of Core's fuzz target (`core:src/test/fuzz/psbt.cpp:59-118`).

use rbw_keys::hash::hash160;
use rbw_keys::signature_data::{SigPair, SignatureData};
use rbw_keys::taproot_builder::{LeafScript, TaprootBuilder};
use rbw_keys::{KeyId, KeyOriginInfo, Script, TxOut, Txid, XOnlyPubKey};
use rbw_psbt::{PsbtInput, PsbtOutput, PsbtVersion, TapTree};

use crate::bytes::{pub_key, x_only};
use crate::random::Generator;

fn filled(input: &PsbtInput) -> SignatureData {
    let mut data = SignatureData::default();
    input.fill_signature_data(&mut data);
    data
}

fn new_input() -> PsbtInput {
    PsbtInput::new(PsbtVersion::V2, Txid([1; 32]), 0, None)
}

/// What the fuzz target asserts of an input.
pub fn assert_input_round_trip(input: &PsbtInput) {
    let data = filled(input);
    let mut made = PsbtInput::new(
        input.version(),
        input.prev_txid,
        input.prev_out,
        input.sequence,
    );
    made.from_signature_data(&data);
    if data.complete {
        assert!(made.final_script_sig == input.final_script_sig);
        assert!(made.final_script_witness == input.final_script_witness);
        return;
    }
    let mut expected = input.clone();
    expected.non_witness_utxo = None;
    expected.witness_utxo = TxOut::default();
    expected.sighash_type = None;
    expected.time_locktime = None;
    expected.height_locktime = None;
    expected.proprietary.clear();
    expected.unknown.clear();
    assert!(made == expected);
}

/// What the fuzz target asserts of an output.
pub fn assert_output_round_trip(output: &PsbtOutput) {
    let mut data = SignatureData::default();
    output.fill_signature_data(&mut data);
    let mut made = PsbtOutput::new(output.version(), output.amount, output.script.clone());
    made.from_signature_data(&data);
    let mut expected = output.clone();
    if expected.tap_tree.is_empty() || !expected.tap_internal_key.is_fully_valid() {
        expected.tap_tree = TapTree::default();
        expected.tap_internal_key = XOnlyPubKey::default();
    }
    // The leaves come out in another order, so they are compared as a sorted list.
    let sorted = |tree: &TapTree| {
        let mut leaves = tree.leaves().to_vec();
        leaves.sort();
        leaves
    };
    assert!(sorted(&made.tap_tree) == sorted(&expected.tap_tree));
    made.tap_tree = TapTree::default();
    expected.tap_tree = TapTree::default();
    expected.proprietary.clear();
    expected.unknown.clear();
    assert!(made == expected);
}

#[test]
fn inputs_and_outputs_round_trip() {
    let mut generator = Generator::new(11);
    for round in 0..300 {
        let version = [PsbtVersion::V0, PsbtVersion::V2][round % 2];
        let psbt = generator.psbt(version);
        psbt.inputs.iter().for_each(assert_input_round_trip);
        psbt.outputs.iter().for_each(assert_output_round_trip);
    }
}

/// A final script or witness is all that goes in and out, and what was there before in `data` does not matter.
#[test]
fn complete_inputs() {
    let mut generator = Generator::new(12);
    for witness in [false, true] {
        let mut input = new_input();
        generator.fill_input(&mut input);
        input.redeem_script = vec![1].into();
        input.hd_keypaths = [(pub_key(1), KeyOriginInfo::default())].into();
        input.tap_key_sig = vec![1; 64];
        if witness {
            input.final_script_witness = vec![vec![2], Vec::new()];
        } else {
            input.final_script_sig = vec![3].into();
        }
        assert_input_round_trip(&input);
        let data = filled(&input);
        assert!(data.complete && data.redeem_script.is_empty());
        assert!(data.signatures.is_empty() && data.taproot_key_path_sig.is_empty());
        assert_eq!(data.script_sig.is_empty(), witness);
        assert_eq!(data.script_witness.is_empty(), !witness);

        // `FromSignatureData` drops what is in BIP174 and leaves the taproot fields (`core:src/psbt.cpp:356-370`).
        let mut finalized = input.clone();
        finalized.final_script_sig = Script::new();
        finalized.final_script_witness = Vec::new();
        let mut expected = input.clone();
        expected.partial_sigs.clear();
        expected.hd_keypaths.clear();
        expected.redeem_script = Script::new();
        expected.witness_script = Script::new();
        finalized.from_signature_data(&data);
        assert!(finalized == expected);
        assert_eq!(finalized.tap_key_sig.len(), 64);

        // Data that is complete and empty takes no final script away.
        let empty = SignatureData {
            complete: true,
            ..SignatureData::default()
        };
        finalized.from_signature_data(&empty);
        assert!(finalized == expected);

        // `data` that was complete before takes nothing from an input that is not final.
        let mut before = SignatureData {
            complete: true,
            ..SignatureData::default()
        };
        let mut open = input;
        open.final_script_sig = Script::new();
        open.final_script_witness = Vec::new();
        open.fill_signature_data(&mut before);
        assert!(before.redeem_script.is_empty() && before.taproot_key_path_sig.is_empty());
    }
}

/// What is there is kept in the maps, and replaced in the single fields (`core:src/psbt.cpp:302-352`).
#[test]
fn filling_in_what_is_there() {
    let pair = |byte: u8| SigPair {
        pub_key: pub_key(1),
        signature: vec![byte],
    };
    let id = pub_key(1).id();
    let mut input = new_input();
    input.partial_sigs = [(id, pair(1))].into();
    input.redeem_script = vec![1].into();
    input.witness_script = vec![1].into();
    input.tap_key_sig = vec![1; 64];
    input.tap_internal_key = XOnlyPubKey([1; 32]);
    input.tap_merkle_root = [1; 32];
    input.hd_keypaths = [(pub_key(1), KeyOriginInfo::default())].into();
    input.tap_bip32_paths = [(XOnlyPubKey(x_only(1)), Default::default())].into();
    input.sha256_preimages = [([1; 32], vec![1])].into();
    let mut data = SignatureData {
        redeem_script: vec![2].into(),
        witness_script: vec![2].into(),
        signatures: [(id, pair(2))].into(),
        taproot_key_path_sig: vec![2; 64],
        sha256_preimages: [([1; 32], vec![2])].into(),
        ..SignatureData::default()
    };
    data.tr_spend_data.internal_key = XOnlyPubKey([2; 32]);
    data.tr_spend_data.merkle_root = [2; 32];
    input.fill_signature_data(&mut data);
    assert!(data.signatures[&id] == pair(2));
    assert_eq!(data.sha256_preimages[&[1; 32]], [2]);
    assert_eq!(data.redeem_script, vec![1].into());
    assert_eq!(data.witness_script, vec![1].into());
    assert_eq!(data.taproot_key_path_sig, [1; 64]);
    assert_eq!(data.tr_spend_data.internal_key, XOnlyPubKey([1; 32]));
    assert_eq!(data.tr_spend_data.merkle_root, [1; 32]);
    assert!(data.misc_pub_keys[&id] == (pub_key(1), KeyOriginInfo::default()));
    // Taproot keys are by the hash of their 32 bytes, which is not that of a key of 33 (`core:src/psbt.cpp:331`).
    let tap_id = KeyId(hash160(&x_only(1)));
    assert!(tap_id != id);
    assert_eq!(data.tap_pub_keys[&tap_id], XOnlyPubKey(x_only(1)));
    assert_eq!(data.tap_pub_keys.len(), 1);

    // An input with nothing changes nothing.
    let before = data.clone();
    new_input().fill_signature_data(&mut data);
    assert!(data.redeem_script == before.redeem_script);
    assert_eq!(data.taproot_key_path_sig, before.taproot_key_path_sig);
    assert!(data.tr_spend_data == before.tr_spend_data);
}

/// The other way: scripts are kept, the single taproot fields are replaced (`core:src/psbt.cpp:372-418`).
#[test]
fn taking_what_is_missing() {
    let mut input = new_input();
    input.redeem_script = vec![1].into();
    input.tap_key_sig = vec![1; 64];
    input.tap_internal_key = XOnlyPubKey([1; 32]);
    input.tap_merkle_root = [1; 32];
    input.hd_keypaths = [(
        pub_key(1),
        KeyOriginInfo {
            fingerprint: [1; 4],
            path: Vec::new(),
        },
    )]
    .into();
    let before = input.clone();
    input.from_signature_data(&SignatureData::default());
    assert!(input == before);

    let mut data = SignatureData {
        redeem_script: vec![2].into(),
        witness_script: vec![2].into(),
        taproot_key_path_sig: vec![2; 65],
        ..SignatureData::default()
    };
    data.tr_spend_data.internal_key = XOnlyPubKey([2; 32]);
    data.tr_spend_data.merkle_root = [2; 32];
    for byte in [1, 2] {
        let entry = (pub_key(byte), KeyOriginInfo::default());
        data.misc_pub_keys.insert(pub_key(byte).id(), entry);
    }
    input.from_signature_data(&data);
    assert_eq!(input.redeem_script, vec![1].into());
    assert_eq!(input.witness_script, vec![2].into());
    assert_eq!(input.tap_key_sig, [2; 65]);
    assert_eq!(input.tap_internal_key, XOnlyPubKey([2; 32]));
    assert_eq!(input.tap_merkle_root, [2; 32]);
    assert_eq!(input.hd_keypaths.len(), 2);
    assert_eq!(input.hd_keypaths[&pub_key(1)].fingerprint, [1; 4]);
}

/// The spend data of an output's tree is that of the builder.
#[test]
fn an_outputs_tree() {
    let leaves = vec![
        (1, 0xc0, LeafScript(vec![0x51])),
        (2, 0xc0, LeafScript(vec![0x52])),
        (2, 0xc2, LeafScript(Vec::new())),
    ];
    let internal = XOnlyPubKey(x_only(1));
    let mut builder = TaprootBuilder::new();
    for (depth, version, script) in &leaves {
        builder.add(usize::from(*depth), &script.0, *version, true);
    }
    assert!(builder.finalize(&internal).is_some());
    let expected = builder.spend_data().unwrap();
    assert_eq!(expected.scripts.len(), 3);

    let mut output = PsbtOutput::new(PsbtVersion::V2, 1, Script::new());
    output.tap_tree = TapTree::new(leaves.clone()).unwrap();
    output.tap_internal_key = internal;
    assert_output_round_trip(&output);
    let mut data = SignatureData::default();
    output.fill_signature_data(&mut data);
    assert!(data.tr_spend_data == expected);
    assert!(data.tr_builder.as_ref().unwrap().output_key() == builder.output_key());

    // What is there is kept, but for the internal key (`core:src/psbt.cpp:497-499`).
    let mut data = SignatureData::default();
    data.tr_spend_data.internal_key = XOnlyPubKey([7; 32]);
    data.tr_spend_data.merkle_root = [7; 32];
    output.fill_signature_data(&mut data);
    assert_eq!(data.tr_spend_data.internal_key, internal);
    assert_eq!(data.tr_spend_data.merkle_root, [7; 32]);
    assert!(data.tr_spend_data.scripts == expected.scripts);

    // Coming out, the branch that was added last is first.
    let mut made = PsbtOutput::new(PsbtVersion::V2, 1, Script::new());
    made.from_signature_data(&data);
    assert_eq!(
        made.tap_tree.leaves(),
        [leaves[2].clone(), leaves[1].clone(), leaves[0].clone()]
    );
    // A builder without leaves, one that is no whole tree and one that does not know all leaves change nothing.
    for builder in [
        TaprootBuilder::new(),
        TaprootBuilder::new().add(1, &[], 0xc0, true).clone(),
        TaprootBuilder::new()
            .add(1, &[], 0xc0, true)
            .add_omitted(1, &[1; 32])
            .clone(),
    ] {
        data.tr_builder = Some(builder);
        let before = made.clone();
        made.from_signature_data(&data);
        assert!(made == before);
    }
    // One that knows none has no leaves, as in Core.
    data.tr_builder = Some(TaprootBuilder::new().add_omitted(0, &[1; 32]).clone());
    made.from_signature_data(&data);
    assert!(made.tap_tree.is_empty());

    // Without a key, and with one that is no point, the tree is left out.
    for key in [XOnlyPubKey::default(), XOnlyPubKey([0xff; 32])] {
        output.tap_internal_key = key;
        let mut data = SignatureData::default();
        output.fill_signature_data(&mut data);
        assert!(data.tr_builder.is_none());
        assert!(data.tr_spend_data == Default::default());
        assert_output_round_trip(&output);
    }
}
