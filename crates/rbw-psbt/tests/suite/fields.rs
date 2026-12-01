//! Every field, byte by byte: where it is in the bytes, and what it becomes.

use std::collections::{BTreeMap, BTreeSet};

use rbw_keys::taproot_builder::{ControlBlock, LeafScript};
use rbw_keys::{ExtKey, KeyOriginInfo, PubKey, Transaction, TxOut, Txid, XOnlyPubKey};
use rbw_psbt::{
    PartiallySignedTransaction, PsbtInput, PsbtOutput, PsbtVersion, SerializeError, TapTree,
    TxModifiable, decode_raw_psbt,
};

use crate::bytes::{
    TXID, compact, global_v0, global_v2, input_v2, map, output_v2, psbt, pub_key, raw, record,
    signature, transaction, uncompressed, x_only,
};
use crate::canonical::canonical;
use crate::rng::Rng;

/// The transaction that has output 3, with a witness, which is not written.
fn previous() -> Transaction {
    let mut previous = transaction();
    previous.inputs[0].witness = vec![vec![1, 2, 3]];
    previous.outputs = vec![
        TxOut {
            value: 5,
            script_pub_key: vec![0x51].into(),
        };
        4
    ];
    previous
}

/// Records that are there once for each of two keys, in the order of `order`.
fn pair<K: Ord>(of: impl Fn(u8) -> Vec<u8>, order: impl Fn(u8) -> K) -> Vec<Vec<u8>> {
    let mut bytes = [1u8, 2];
    bytes.sort_by_key(|byte| order(*byte));
    bytes.map(of).to_vec()
}

fn ids(byte: u8) -> [u8; 20] {
    pub_key(byte).id().0
}

fn keys(byte: u8) -> Vec<u8> {
    pub_key(byte).as_bytes().to_vec()
}

const ORIGIN: [u8; 12] = [1, 2, 3, 4, 0x2a, 0, 0, 0x80, 5, 0, 0, 0];

/// The fields an input that is not final can have, in Core's order (`core:src/psbt.h:360-506`), without the two
/// that say what it spends.
fn input_fields() -> Vec<Vec<u8>> {
    let mut fields = Vec::new();
    // `PSBT_IN_PARTIAL_SIG`: by the hash of the key, and one key of 65 bytes.
    let mut signatures: Vec<(PubKey, u8)> =
        vec![(pub_key(1), 1), (pub_key(2), 2), (uncompressed(3), 3)];
    signatures.sort_by_key(|(key, _)| key.id());
    for (key, byte) in signatures {
        fields.push(record(0x02, &[key.as_bytes()], &signature(byte)));
    }
    fields.push(record(0x03, &[], &[0x81, 0, 0, 0]));
    fields.push(record(0x04, &[], &[0x51, 0x52]));
    fields.push(record(0x05, &[], &[0x53]));
    fields.extend(pair(|byte| record(0x06, &[&keys(byte)], &ORIGIN), keys));
    for kind in [0x0a, 0x0b, 0x0c, 0x0d] {
        let len = if kind % 2 == 0 { 20 } else { 32 };
        for byte in [7u8, 9] {
            fields.push(record(kind, &[&vec![byte; len]], &[byte; 3]));
        }
        if kind == 0x0d {
            // An empty preimage.
            fields.push(record(kind, &[&[10; 32]], &[]));
        }
    }
    fields.push(record(0x13, &[], &[0x33; 64]));
    for leaf in [3u8, 4] {
        fields.push(record(0x14, &[&[6; 32], &[leaf; 32]], &[leaf; 65]));
    }
    // `PSBT_IN_TAP_LEAF_SCRIPT`: by script and version, then the shorter control block. No check is made of it.
    for (script, version, block) in [
        (&[0x51][..], 0xc0u8, vec![9u8; 33]),
        (&[0x51], 0xc0, vec![1; 65]),
        (&[0x51], 0xc0, vec![2; 65]),
        (&[0x51], 0xc2, vec![3; 33]),
        (&[0x51, 0x00], 0x01, vec![4; 33]),
    ] {
        let value = [script, &[version]].concat();
        fields.push(record(0x15, &[&block], &value));
    }
    for byte in [1u8, 2] {
        let mut value = compact(usize::from(byte));
        for hash in 0..byte {
            value.extend_from_slice(&[hash; 32]);
        }
        value.extend_from_slice(&ORIGIN);
        fields.push(record(0x16, &[&[byte; 32]], &value));
    }
    fields.push(record(0x17, &[], &[0x44; 32]));
    fields.push(record(0x18, &[], &[0x45; 32]));
    fields.extend(pair(
        |byte| {
            let participants = [keys(5), keys(4), keys(5)].concat();
            record(0x1a, &[&keys(byte)], &participants)
        },
        keys,
    ));
    for (kind, value) in [(0x1b, vec![0x66; 66]), (0x1c, vec![0x67; 32])] {
        for aggregate in [1u8, 2].map(keys) {
            for leaf in [&[][..], &[1; 32], &[2; 32]] {
                for participant in pair(keys, keys) {
                    fields.push(record(kind, &[&participant, &aggregate, leaf], &value));
                }
            }
        }
    }
    sort_by_aggregate(&mut fields);
    fields
}

/// The two MuSig2 fields are by aggregate key first, and the keys of the test are in no special order.
fn sort_by_aggregate(fields: &mut [Vec<u8>]) {
    let musig: Vec<usize> = (0..fields.len())
        .filter(|index| matches!(fields[*index][1], 0x1b | 0x1c))
        .collect();
    let range = musig[0]..musig[musig.len() - 1] + 1;
    fields[range].sort_by_key(|field| {
        let key = &field[1..1 + usize::from(field[0])];
        (key[0], key[34..].to_vec(), key[1..34].to_vec())
    });
}

/// Proprietary and unknown records, in the order of their keys.
fn others() -> [Vec<Vec<u8>>; 2] {
    let proprietary = vec![
        raw(&[0xfc, 0, 0], b"none"),
        raw(&[0xfc, 2, b'a', b'b', 7], b""),
        raw(&[0xfc, 2, b'a', b'b', 0xfd, 0, 1, 9], b"two"),
    ];
    let unknown = vec![
        raw(&[0x7e], b"one"),
        raw(&[0x7e, 0], b""),
        raw(&[0xf0, 1, 2], b"two"),
        raw(&[0xfd, 0xfd, 0], b"a type of three bytes"),
    ];
    [proprietary, unknown]
}

/// The fields of an output in Core's order (`core:src/psbt.h:984-1061`), without `middle` of version 2.
fn output_fields(middle: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let [proprietary, unknown] = others();
    let mut fields = vec![record(0x00, &[], &[0x51, 0x52]), record(0x01, &[], &[0x53])];
    fields.extend(pair(|byte| record(0x02, &[&keys(byte)], &ORIGIN), keys));
    fields.extend_from_slice(middle);
    fields.extend(proprietary);
    fields.push(record(0x05, &[], &x_only(1)));
    // Depth, version, script.
    fields.push(record(
        0x06,
        &[],
        &[1, 0xc0, 1, 0x51, 2, 0xc0, 0, 2, 0xfe, 2, 0x52, 0x53],
    ));
    let value = [&[0][..], &ORIGIN].concat();
    fields.push(record(0x07, &[&[8; 32]], &value));
    fields.push(record(0x08, &[&keys(1)], &keys(2)));
    fields.extend(unknown);
    fields
}

fn xpub(byte: u8) -> Vec<u8> {
    let mut xpub = ExtKey::from_seed(&[byte; 32]).unwrap().neuter();
    xpub.version = [4, 0x88, 0xb2, 0x1e];
    xpub.encode_with_version().unwrap().to_vec()
}

/// Global extended public keys: by origin, then by key (`core:src/psbt.h:1285-1295`).
fn xpubs() -> Vec<Vec<u8>> {
    let mut first = [1u8, 2].map(xpub);
    first.sort_by(|a, b| a[45..].cmp(&b[45..]));
    let [a, b] = first;
    vec![
        record(0x01, &[&a], &[0, 0, 0, 1]),
        record(0x01, &[&b], &[0, 0, 0, 1]),
        record(0x01, &[&xpub(3)], &[0, 0, 0, 1, 9, 0, 0, 0]),
        // Steps are compared as numbers: 256 is above 9.
        record(0x01, &[&xpub(4)], &[0, 0, 0, 1, 0, 1, 0, 0]),
        record(0x01, &[&xpub(5)], &[0, 0, 0, 2]),
    ]
}

/// Whatever the order of the records, they are written in Core's.
fn assert_layout(
    global: &[Vec<u8>],
    input: &[Vec<u8>],
    output: &[Vec<u8>],
) -> PartiallySignedTransaction {
    let expected = psbt(&[map(global), map(input), map(output)]);
    let parsed = decode_raw_psbt(&expected).unwrap();
    assert!(parsed.to_bytes().unwrap() == expected);
    assert!(canonical(&expected) == expected);
    let mut rng = Rng::new(9);
    for _ in 0..20 {
        let shuffled = [global, input, output].map(|records| {
            let mut records = records.to_vec();
            for index in (1..records.len()).rev() {
                records.swap(index, rng.below(index + 1));
            }
            map(&records)
        });
        let parsed_again = decode_raw_psbt(&psbt(&shuffled)).unwrap();
        assert!(parsed_again == parsed);
        assert!(parsed_again.to_bytes().unwrap() == expected);
    }
    parsed
}

#[test]
fn all_fields_of_version_0() {
    let [proprietary, unknown] = others();
    let mut global = global_v0();
    global.extend(xpubs());
    global.extend(proprietary.clone());
    global.extend(unknown.clone());
    let mut input = vec![record(0x01, &[], &utxo())];
    input.extend(input_fields());
    input.extend(proprietary);
    input.extend(unknown);
    let parsed = assert_layout(&global, &input, &output_fields(&[]));
    assert_eq!(parsed.version(), PsbtVersion::V0);
    assert_eq!(parsed.tx_version, 2);
    assert_eq!(parsed.fallback_locktime, Some(7));
    assert!(parsed.unsigned_tx() == Some(transaction()));
    assert_eq!(parsed.unique_id(), Some(transaction().txid()));
    check_input(&parsed.inputs[0]);
    check_output(&parsed.outputs[0]);
    assert_eq!(parsed.inputs[0].sequence, Some(0xffff_fffd));
}

/// An output of 1000 with the script `OP_TRUE`.
fn utxo() -> Vec<u8> {
    let mut utxo = 1000i64.to_le_bytes().to_vec();
    utxo.extend_from_slice(&[1, 0x51]);
    utxo
}

#[test]
fn all_fields_of_version_2() {
    let [proprietary, unknown] = others();
    let mut global = xpubs();
    global.push(record(0x02, &[], &[3, 0, 0, 0]));
    global.push(record(0x03, &[], &[1, 2, 3, 4]));
    global.push(record(0x04, &[], &[1]));
    global.push(record(0x05, &[], &[1]));
    global.push(record(0x06, &[], &[0xff]));
    global.push(record(0xfb, &[], &[2, 0, 0, 0]));
    global.extend(proprietary.clone());
    global.extend(unknown.clone());
    let mut input = vec![record(0x01, &[], &utxo())];
    input.extend(input_fields());
    input.extend([
        record(0x0e, &[], &TXID.0),
        record(0x0f, &[], &[3, 0, 0, 0]),
        record(0x10, &[], &[0xfd, 0xff, 0xff, 0xff]),
        record(0x11, &[], &500_000_000u32.to_le_bytes()),
        record(0x12, &[], &499_999_999u32.to_le_bytes()),
    ]);
    input.extend(proprietary);
    input.extend(unknown);
    let parsed = assert_layout(&global, &input, &output_fields(&output_v2()));
    assert_eq!(parsed.version(), PsbtVersion::V2);
    assert_eq!(parsed.tx_version, 3);
    assert_eq!(parsed.fallback_locktime, Some(0x0403_0201));
    assert_eq!(parsed.tx_modifiable, Some(TxModifiable(0xff)));
    check_input(&parsed.inputs[0]);
    check_output(&parsed.outputs[0]);
    let input = &parsed.inputs[0];
    assert_eq!((input.prev_txid, input.prev_out), (TXID, 3));
    assert_eq!(input.sequence, Some(0xffff_fffd));
    assert_eq!(input.time_locktime, Some(500_000_000));
    assert_eq!(input.height_locktime, Some(499_999_999));
    assert_eq!(parsed.compute_time_lock(), Some(499_999_999));
    assert_eq!(parsed.outputs[0].amount, 1000);

    assert_eq!(parsed.xpubs.len(), 4);
    assert_eq!(parsed.proprietary.len(), 3);
    assert_eq!(parsed.unknown.len(), 4);
    let sizes: Vec<usize> = parsed.xpubs.values().map(BTreeSet::len).collect();
    assert_eq!(sizes, [2, 1, 1, 1]);
}

fn check_input(input: &PsbtInput) {
    let origin = KeyOriginInfo {
        fingerprint: [1, 2, 3, 4],
        path: vec![0x8000_002a, 5],
    };
    assert!(input.non_witness_utxo.is_none());
    assert_eq!(input.witness_utxo.value, 1000);
    assert_eq!(input.utxo().unwrap().script_pub_key, vec![0x51].into());
    assert_eq!(input.partial_sigs.len(), 3);
    for byte in [1, 2] {
        let pair = &input.partial_sigs[&pub_key(byte).id()];
        assert!(pair.pub_key == pub_key(byte) && pair.signature == signature(byte));
    }
    assert!(ids(1) != ids(2));
    assert_eq!(input.sighash_type, Some(0x81));
    assert_eq!(input.redeem_script, vec![0x51, 0x52].into());
    assert_eq!(input.witness_script, vec![0x53].into());
    assert!(
        input.hd_keypaths == BTreeMap::from([1, 2].map(|byte| (pub_key(byte), origin.clone())))
    );
    assert_eq!(input.ripemd160_preimages[&[9; 20]], [9; 3]);
    assert_eq!(input.sha256_preimages[&[7; 32]], [7; 3]);
    assert_eq!(input.hash160_preimages[&[7; 20]], [7; 3]);
    assert_eq!(input.hash256_preimages.len(), 3);
    assert!(input.hash256_preimages[&[10; 32]].is_empty());
    assert_eq!(input.tap_key_sig, [0x33; 64]);
    assert_eq!(
        input.tap_script_sigs[&(XOnlyPubKey([6; 32]), [4; 32])],
        [4; 65]
    );
    assert_eq!(input.tap_scripts.len(), 3);
    assert!(
        input.tap_scripts[&(LeafScript(vec![0x51]), 0xc0)]
            == BTreeSet::from([vec![9; 33], vec![1; 65], vec![2; 65]].map(ControlBlock))
    );
    let (hashes, tap_origin) = &input.tap_bip32_paths[&XOnlyPubKey([2; 32])];
    assert!(*hashes == BTreeSet::from([[0; 32], [1; 32]]) && *tap_origin == origin);
    assert_eq!(input.tap_internal_key, XOnlyPubKey([0x44; 32]));
    assert_eq!(input.tap_merkle_root, [0x45; 32]);
    assert!(input.musig2_participants[&pub_key(2)] == [pub_key(5), pub_key(4), pub_key(5)]);
    assert_eq!(input.musig2_pub_nonces.len(), 6);
    assert_eq!(
        input.musig2_pub_nonces[&(pub_key(1), [2; 32])][&pub_key(2)],
        [0x66; 66]
    );
    assert_eq!(
        input.musig2_partial_sigs[&(pub_key(2), [0; 32])][&pub_key(1)],
        [0x67; 32]
    );
    let proprietary: Vec<(&[u8], u64)> = input
        .proprietary
        .iter()
        .map(|record| (record.identifier.as_slice(), record.subtype))
        .collect();
    assert_eq!(proprietary, [(&b""[..], 0), (b"ab", 7), (b"ab", 0x100)]);
    assert_eq!(input.unknown.len(), 4);
    assert!(input.has_signatures() && !input.is_signed());
}

fn check_output(output: &PsbtOutput) {
    assert_eq!(output.script, vec![0x51].into());
    assert_eq!(output.redeem_script, vec![0x51, 0x52].into());
    assert_eq!(output.witness_script, vec![0x53].into());
    assert_eq!(output.hd_keypaths.len(), 2);
    assert_eq!(output.tap_internal_key, XOnlyPubKey(x_only(1)));
    assert_eq!(
        output.tap_tree.leaves(),
        [
            (1, 0xc0, LeafScript(vec![0x51])),
            (2, 0xc0, LeafScript(vec![])),
            (2, 0xfe, LeafScript(vec![0x52, 0x53]))
        ]
    );
    let (hashes, origin) = &output.tap_bip32_paths[&XOnlyPubKey([8; 32])];
    assert!(hashes.is_empty() && origin.path.len() == 2);
    assert!(output.musig2_participants[&pub_key(1)] == [pub_key(2)]);
    assert_eq!((output.proprietary.len(), output.unknown.len()), (3, 4));
}

/// Inputs with other things than a PSBT of version 2 with one input and no output gives are put in here.
fn parse_input(records: &[Vec<u8>]) -> PsbtInput {
    let mut input = input_v2();
    input.extend_from_slice(records);
    let mut parsed = decode_raw_psbt(&psbt(&[map(&global_v2(1, 0)), map(&input)])).unwrap();
    parsed.inputs.pop().unwrap()
}

fn written(input: &PsbtInput) -> Vec<u8> {
    let mut out = Vec::new();
    input.serialize(&mut out).unwrap();
    out
}

/// The previous transaction is read with its witnesses and written without (`core:src/psbt.h:362-365`, `:594-600`).
#[test]
fn the_previous_transaction() {
    let previous = previous();
    let mut records = vec![
        record(0x00, &[], &previous.to_bytes()),
        record(0x0e, &[], &previous.txid().0),
        record(0x0f, &[], &[3, 0, 0, 0]),
    ];
    let parsed = decode_raw_psbt(&psbt(&[map(&global_v2(1, 0)), map(&records)])).unwrap();
    let input = &parsed.inputs[0];
    assert!(**input.non_witness_utxo.as_ref().unwrap() == previous);
    assert_eq!(input.utxo(), Some(&previous.outputs[3]));
    records[0] = record(0x00, &[], &previous.to_bytes_without_witness());
    assert!(written(input) == map(&records));
    assert!(previous.to_bytes() != previous.to_bytes_without_witness());

    // `GetUTXO`: the transaction comes first, and it has to be the right one.
    let mut other = input.clone();
    other.witness_utxo = TxOut {
        value: 1,
        script_pub_key: Vec::new().into(),
    };
    assert_eq!(other.utxo().unwrap().value, 5);
    other.prev_out = 4;
    assert!(other.utxo().is_none());
    other.prev_out = 3;
    other.prev_txid = Txid([1; 32]);
    assert!(other.utxo().is_none());
    other.non_witness_utxo = None;
    assert_eq!(other.utxo().unwrap().value, 1);
    other.witness_utxo = TxOut::default();
    assert!(other.utxo().is_none());
}

/// A final script or witness puts out what it was made from, and nothing else (`core:src/psbt.h:371`).
#[test]
fn final_inputs_lose_what_they_were_made_from() {
    let mut base = vec![record(0x01, &[], &utxo())];
    base.extend(input_fields());
    let [proprietary, unknown] = others();
    let tail: Vec<Vec<u8>> = [input_v2(), proprietary, unknown].concat();
    for last in [
        vec![record(0x07, &[], &[0x51])],
        vec![record(0x08, &[], &[2, 1, 9, 0])],
        vec![record(0x07, &[], &[0x51]), record(0x08, &[], &[2, 1, 9, 0])],
    ] {
        let mut input = base.clone();
        input.extend(last.clone());
        input.extend(tail.clone());
        let whole = psbt(&[map(&global_v2(1, 0)), map(&input)]);
        let parsed = decode_raw_psbt(&whole).unwrap();
        assert!(parsed.inputs[0].is_signed());
        assert_eq!(parsed.inputs[0].partial_sigs.len(), 3);
        let mut expected = vec![base[0].clone()];
        expected.extend(last);
        expected.extend(tail.clone());
        let expected = psbt(&[map(&global_v2(1, 0)), map(&expected)]);
        assert!(parsed.to_bytes().unwrap() == expected);
        assert!(canonical(&whole) == expected);
    }
}

/// What a field's null value is, is not written.
#[test]
fn null_values_are_read_and_not_written() {
    let mut null_utxo = (-1i64).to_le_bytes().to_vec();
    null_utxo.extend_from_slice(&[1, 0x51]);
    let input = parse_input(&[
        record(0x01, &[], &null_utxo),
        record(0x04, &[], &[]),
        record(0x05, &[], &[]),
        record(0x07, &[], &[]),
        record(0x08, &[], &[0]),
        record(0x17, &[], &[0; 32]),
        record(0x18, &[], &[0; 32]),
    ]);
    assert!(written(&input) == map(&input_v2()));
    assert!(!input.is_signed() && input.utxo().is_none());

    let mut output = output_v2();
    output.extend([
        record(0x00, &[], &[]),
        record(0x01, &[], &[]),
        record(0x05, &[], &[0; 32]),
    ]);
    let parsed = decode_raw_psbt(&psbt(&[map(&global_v2(0, 1)), map(&output)])).unwrap();
    let expected = psbt(&[map(&global_v2(0, 1)), map(&output_v2())]);
    assert!(parsed.to_bytes().unwrap() == expected);

    // Amounts and scripts of outputs are what they are.
    let odd = vec![
        record(0x03, &[], &i64::MIN.to_le_bytes()),
        record(0x04, &[], &[]),
    ];
    let whole = psbt(&[map(&global_v2(0, 1)), map(&odd)]);
    let parsed = decode_raw_psbt(&whole).unwrap();
    assert_eq!(parsed.outputs[0].amount, i64::MIN);
    assert!(parsed.to_bytes().unwrap() == whole);
}

/// Numbers that nothing checks.
#[test]
fn signed_and_odd_numbers() {
    let input = parse_input(&[record(0x03, &[], &[0xff, 0xff, 0xff, 0xff])]);
    assert_eq!(input.sighash_type, Some(-1));
    let mut expected = vec![record(0x03, &[], &[0xff; 4])];
    expected.extend(input_v2());
    assert!(written(&input) == map(&expected));
}

/// A version record of 0 is read and not written (`core:src/psbt.h:1318`).
#[test]
fn version_0_may_be_stated() {
    let mut global = global_v0();
    let without = psbt(&[map(&global), map(&[]), map(&[])]);
    global.push(record(0xfb, &[], &[0; 4]));
    let with = psbt(&[map(&global), map(&[]), map(&[])]);
    let parsed = decode_raw_psbt(&with).unwrap();
    assert!(parsed == decode_raw_psbt(&without).unwrap());
    assert!(parsed.to_bytes().unwrap() == without);
    assert!(canonical(&with) == without);
}

/// `m_xpubs` is a set by key and chain code: of two extended keys that differ in the rest, the first is kept if they have
/// one origin (`core:src/psbt.h:1468-1476`).
#[test]
fn extended_keys_that_are_one_in_a_set() {
    let first = xpub(1);
    let mut second = first.clone();
    // The version, and a depth, which a fingerprint may go with.
    second[0] ^= 1;
    second[4] = 3;
    let parse = |records: &[Vec<u8>]| {
        let mut global = records.to_vec();
        global.extend(global_v2(0, 0));
        decode_raw_psbt(&psbt(&[map(&global)])).unwrap()
    };
    let written = |psbt: &PartiallySignedTransaction| psbt.to_bytes().unwrap();
    let one = record(0x01, &[&first], &[1, 1, 1, 1]);
    let same_origin = record(0x01, &[&second], &[1, 1, 1, 1]);
    let other_origin = record(0x01, &[&second], &[2, 2, 2, 2]);
    assert!(
        written(&parse(&[one.clone(), same_origin.clone()]))
            == written(&parse(std::slice::from_ref(&one)))
    );
    assert!(
        written(&parse(&[same_origin.clone(), one.clone()]))
            == written(&parse(std::slice::from_ref(&same_origin)))
    );
    let both = parse(&[other_origin, one.clone()]);
    assert_eq!(both.xpubs.len(), 2);
    assert!(
        both.xpubs[&KeyOriginInfo {
            fingerprint: [2; 4],
            path: Vec::new()
        }]
            .iter()
            .all(|xpub| xpub.key().depth == 3)
    );
}

/// Of a set of leaf hashes a second one is dropped, and they are sorted (`core:src/psbt.h:836-840`).
#[test]
fn leaf_hashes_are_a_set() {
    let value = |hashes: &[u8]| {
        let mut value = compact(hashes.len());
        for hash in hashes {
            value.extend_from_slice(&[*hash; 32]);
        }
        value.extend_from_slice(&ORIGIN);
        value
    };
    let input = parse_input(&[record(0x16, &[&[1; 32]], &value(&[9, 1, 9, 4]))]);
    let mut expected = vec![record(0x16, &[&[1; 32]], &value(&[1, 4, 9]))];
    expected.extend(input_v2());
    assert!(written(&input) == map(&expected));
}

/// A MuSig2 leaf hash of zeros is the same as none: the first of the two is kept, and no hash is written
/// (`core:src/psbt.h:253`, `:481-505`).
#[test]
fn a_zero_leaf_hash_is_no_leaf_hash() {
    let (participant, aggregate) = (keys(1), keys(2));
    let with = |byte: u8| record(0x1c, &[&participant, &aggregate, &[0; 32]], &[byte; 32]);
    let without = |byte: u8| record(0x1c, &[&participant, &aggregate], &[byte; 32]);
    for (records, kept) in [
        (vec![with(1), without(2)], 1),
        (vec![without(2), with(1)], 2),
        (vec![with(3)], 3),
    ] {
        let mut expected = vec![without(kept)];
        expected.extend(input_v2());
        assert!(written(&parse_input(&records)) == map(&expected));
    }
}

/// A key and its other form are two keys; a key of 65 bytes with the header of a hybrid one is one, too.
#[test]
fn partial_signatures_are_by_the_hash_of_the_key() {
    let mut hybrid = uncompressed(1).as_bytes().to_vec();
    hybrid[0] = 6 + (hybrid[64] & 1);
    assert!(PubKey::from_slice(&hybrid).is_fully_valid());
    let input = parse_input(&[
        record(0x02, &[pub_key(1).as_bytes()], &signature(1)),
        record(0x02, &[uncompressed(1).as_bytes()], &signature(2)),
        record(0x02, &[&hybrid], &signature(3)),
    ]);
    assert_eq!(input.partial_sigs.len(), 3);
}

/// What Core's serialization throws for, and what ours refuses where Core asserts.
#[test]
fn keys_that_cannot_be_written() {
    let mut psbt = PartiallySignedTransaction::new(&transaction(), PsbtVersion::V2);
    psbt.inputs[0]
        .hd_keypaths
        .insert(PubKey::default(), KeyOriginInfo::default());
    assert_eq!(psbt.to_bytes(), Err(SerializeError::InvalidPubKey));
    assert_eq!(
        psbt.to_bytes().unwrap_err().to_string(),
        "Invalid CPubKey being serialized"
    );
    // A final input is written without them.
    psbt.inputs[0].final_script_sig = vec![0x51].into();
    assert!(psbt.to_bytes().is_ok());
    psbt.outputs[0]
        .hd_keypaths
        .insert(PubKey::default(), KeyOriginInfo::default());
    assert_eq!(psbt.to_base64(), Err(SerializeError::InvalidPubKey));
}

#[test]
fn trees_that_are_none() {
    let tree = |leaves: &[(u8, u8)]| {
        TapTree::new(
            leaves
                .iter()
                .map(|(depth, version)| (*depth, *version, LeafScript(vec![0x51])))
                .collect(),
        )
    };
    assert!(tree(&[]).unwrap().is_empty());
    assert!(tree(&[(0, 0xc0)]).is_some());
    assert!(tree(&[(1, 0xc0), (1, 0)]).is_some());
    assert!(tree(&[(1, 0xc0), (1, 0xc1)]).is_none());
    assert!(tree(&[(1, 0xc0)]).is_none());
    assert!(tree(&[(0, 0xc0), (0, 0xc0)]).is_none());
    assert!(tree(&[(129, 0xc0), (129, 0xc0)]).is_none());
}

// The sizes `parse` names: what one input and one output cost, whatever the PSBT says of them.
const _: () = assert!(size_of::<PsbtInput>() <= 800);
const _: () = assert!(size_of::<PsbtOutput>() <= 300);
