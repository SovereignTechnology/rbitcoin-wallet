//! Combining. The first tests are the parts of `test/functional/rpc_psbt.py` that need no wallet and no signer
//! (`core:test/functional/rpc_psbt.py:328-471`, `:560-566`, `:1109-1132`, `:1572-1580`). The others are ours.

use rbw_keys::key_io::decode_ext_pub_key;
use rbw_keys::params::REGTEST;
use rbw_keys::taproot_builder::{ControlBlock, LeafScript, LeafScripts};
use rbw_keys::{KeyOriginInfo, OutPoint, Script, Transaction, TxIn, TxOut, Txid};
use rbw_psbt::{
    PartiallySignedTransaction, ProprietaryRecords, PsbtInput, PsbtVersion, TxModifiable,
    combine_psbts, count_unsigned_inputs, decode_base64_psbt, decode_raw_psbt,
    precompute_psbt_data, remove_unnecessary_transactions,
};

use crate::bytes::{compact, map, psbt, raw, record, transaction};

/// The transaction of the tests of `combinepsbt` (`core:test/functional/rpc_psbt.py:337-339`).
fn aa_transaction() -> Transaction {
    Transaction {
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: Txid([0xaa; 32]),
                index: 0,
            },
            sequence: 0,
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 0,
            script_pub_key: Script::new(),
        }],
        version: 2,
        lock_time: 0,
    }
}

/// A PSBT for that transaction with more records.
fn with(global: &[Vec<u8>], input: &[Vec<u8>], output: &[Vec<u8>]) -> PartiallySignedTransaction {
    let mut records = vec![record(0, &[], &aa_transaction().to_bytes_without_witness())];
    records.extend_from_slice(global);
    decode_raw_psbt(&psbt(&[map(&records), map(input), map(output)])).unwrap()
}

/// What `combinepsbt` and then `decodepsbt` do: the result is read again.
fn combined(psbts: &[PartiallySignedTransaction]) -> PartiallySignedTransaction {
    let base64 = combine_psbts(psbts).unwrap().to_base64().unwrap();
    decode_base64_psbt(&base64).unwrap()
}

/// `test_combinepsbt_preserves_proprietary_fields`.
#[test]
fn combinepsbt_preserves_proprietary_fields() {
    let key = |identifier: &[u8], subtype: u8| {
        let mut key = vec![0xfc];
        key.extend(compact(identifier.len()));
        key.extend_from_slice(identifier);
        // The data of the key is the number of the subtype in all of them.
        key.extend_from_slice(&[subtype, subtype]);
        key
    };
    let first = with(
        &[raw(&key(b"gc", 1), &[0xaa])],
        &[raw(&key(b"in", 3), &[0xbb])],
        &[raw(&key(b"out", 5), &[0xcc])],
    );
    let second = with(
        &[raw(&key(b"gc", 2), &[0xdd])],
        &[raw(&key(b"in", 4), &[0xee])],
        &[raw(&key(b"out", 6), &[0xff])],
    );
    let combined = combined(&[first, second]);
    let check = |records: &ProprietaryRecords, identifier: &[u8], entries: [(u8, u8); 2]| {
        let found: Vec<_> = records
            .iter()
            .map(|record| {
                assert_eq!(record.identifier, identifier);
                (record.subtype, record.key.clone(), record.value.clone())
            })
            .collect();
        let expected = entries
            .map(|(subtype, value)| (u64::from(subtype), key(identifier, subtype), vec![value]));
        assert_eq!(found, expected);
    };
    check(&combined.proprietary, b"gc", [(1, 0xaa), (2, 0xdd)]);
    check(
        &combined.inputs[0].proprietary,
        b"in",
        [(3, 0xbb), (4, 0xee)],
    );
    check(
        &combined.outputs[0].proprietary,
        b"out",
        [(5, 0xcc), (6, 0xff)],
    );
}

/// `test_combinepsbt_global_xpub_origin_conflict`.
#[test]
fn combinepsbt_global_xpub_origin_conflict() {
    let xpub = "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp";
    let mut xpub = decode_ext_pub_key(xpub, &REGTEST).unwrap();
    xpub.version = [0x04, 0x35, 0x87, 0xcf];
    let data = xpub.encode_with_version().unwrap();
    let with_origin =
        |fingerprint: u8| with(&[record(0x01, &[&data], &[fingerprint; 4])], &[], &[]);
    let origin = |fingerprint: u8| KeyOriginInfo {
        fingerprint: [fingerprint; 4],
        path: Vec::new(),
    };
    let (zero, one) = (with_origin(0), with_origin(0x11));
    // "The same xpub under both origins would serialize as duplicate keys, making the combined PSBT unparseable".
    for (psbts, kept) in [
        ([zero.clone(), one.clone()], 0),
        // Ours: the other way round.
        ([one, zero], 0x11),
    ] {
        let combined = combined(&psbts);
        assert_eq!(combined.xpubs.len(), 1);
        let xpubs = &combined.xpubs[&origin(kept)];
        assert_eq!(xpubs.len(), 1);
        assert!(xpubs.first().unwrap().key().encode_with_version() == Some(data));
    }
}

/// `test_combinepsbt_tap_leaf_script_conflict`.
#[test]
fn combinepsbt_tap_leaf_script_conflict() {
    // `H_POINT` (`core:test/functional/test_framework/key.py:20`).
    let point = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    let mut block = vec![0xc0];
    block.extend(rbw_coreutil::try_parse_hex(point).unwrap());
    let with_path = |len: usize| [&block[..], &vec![0; len]].concat();
    let (short, long, longer) = (with_path(0), with_path(32), with_path(64));
    let (leaf_a, leaf_b, leaf_c) = (vec![0x51], vec![0x51; 2], vec![0x51; 3]);
    let leaf_scripts = |records: &[(&Vec<u8>, &Vec<u8>)]| {
        let records: Vec<Vec<u8>> = records
            .iter()
            .map(|(script, block)| record(0x15, &[block], &[&script[..], &[0xc0]].concat()))
            .collect();
        with(&[], &records, &[])
    };
    let check = |psbts: &[&PartiallySignedTransaction], expected: &[(&Vec<u8>, &[&Vec<u8>])]| {
        let psbts: Vec<PartiallySignedTransaction> = psbts.iter().copied().cloned().collect();
        let found = combined(&psbts).inputs.remove(0).tap_scripts;
        let expected: LeafScripts = expected
            .iter()
            .map(|(script, blocks)| {
                let blocks = blocks.iter().map(|block| ControlBlock((*block).clone()));
                ((LeafScript((*script).clone()), 0xc0), blocks.collect())
            })
            .collect();
        assert!(found == expected);
    };

    let psbt_a = leaf_scripts(&[(&leaf_a, &short)]);
    let psbt_b = leaf_scripts(&[(&leaf_b, &short)]);
    let psbt_c = leaf_scripts(&[(&leaf_c, &short)]);

    // "The same control block under two leaf scripts would serialize as duplicate keys"
    check(&[&psbt_a, &psbt_b], &[(&leaf_a, &[&short])]);
    // "Reversed, so the leaf script kept is decided by the argument order and not by its content"
    check(&[&psbt_b, &psbt_a], &[(&leaf_b, &[&short])]);
    // "A third PSBT conflicting with what the first merge kept is dropped the same way"
    check(&[&psbt_a, &psbt_b, &psbt_c], &[(&leaf_a, &[&short])]);
    // "Combining a PSBT with itself leaves it untouched"
    assert!(combined(&[psbt_a.clone(), psbt_a.clone()]).to_bytes() == psbt_a.to_bytes());

    // "Records that do not conflict are all kept, whether or not they share a leaf script"
    let same_leaf = leaf_scripts(&[(&leaf_a, &long)]);
    check(&[&psbt_a, &same_leaf], &[(&leaf_a, &[&short, &long])]);
    let other_leaf = leaf_scripts(&[(&leaf_b, &long)]);
    check(
        &[&psbt_a, &other_leaf],
        &[(&leaf_a, &[&short]), (&leaf_b, &[&long])],
    );

    // "Only the conflicting control block of an incoming leaf script is dropped, not all of them"
    let a_two_blocks = leaf_scripts(&[(&leaf_a, &short), (&leaf_a, &long)]);
    let b_two_blocks = leaf_scripts(&[(&leaf_b, &long), (&leaf_b, &longer)]);
    check(
        &[&a_two_blocks, &b_two_blocks],
        &[(&leaf_a, &[&short, &long]), (&leaf_b, &[&longer])],
    );
}

/// `test_decodepsbt_long_sighash_type`: the number is kept. That it has no name is the RPC's business.
#[test]
fn decodepsbt_long_sighash_type() {
    let psbt = with(&[], &[record(0x03, &[], &[1, 1, 0, 0])], &[]);
    assert_eq!(psbt.inputs[0].sighash_type, Some(0x101));
}

/// The middle of `test_combinepsbt_sighash_type` (`core:test/functional/rpc_psbt.py:568-593`): the hash type is there
/// whatever the order.
#[test]
fn combinepsbt_sighash_type() {
    let signed = with(&[], &[record(0x03, &[], &[0x81, 0, 0, 0])], &[]);
    let updated = with(&[], &[], &[]);
    for psbts in [[signed.clone(), updated.clone()], [updated, signed.clone()]] {
        assert_eq!(combined(&psbts).inputs[0].sighash_type, Some(0x81));
    }
    // Ours: the first of two.
    let other = with(&[], &[record(0x03, &[], &[1, 0, 0, 0])], &[]);
    assert_eq!(
        combined(&[signed, other]).inputs[0].sighash_type,
        Some(0x81)
    );
}

/// "Test that unknown values are just passed through", without the wallet.
#[test]
fn unknown_values_are_passed_through() {
    let transaction = Transaction {
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: Txid([0; 32]),
                index: 0,
            },
            sequence: 0,
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 1,
            script_pub_key: vec![0x51].into(),
        }],
        version: 2,
        lock_time: 0,
    };
    let create = |key: &[u8], value: &[u8], version: &[Vec<u8>]| {
        let mut global = vec![record(0, &[], &transaction.to_bytes_without_witness())];
        global.extend_from_slice(version);
        psbt(&[map(&global), map(&[raw(key, value)]), map(&[])])
    };
    let key: Vec<u8> = std::iter::once(0xf0).chain(1..10).collect();
    let value: Vec<u8> = (1..16).collect();
    let unknown_bytes = create(&key, &value, &[]);
    let unknown = decode_raw_psbt(&unknown_bytes).unwrap();
    assert!(unknown.to_bytes().unwrap() == unknown_bytes);

    let mut key2: Vec<u8> = std::iter::once(0xf0).chain(1..9).collect();
    key2.extend_from_slice(&[0; 11]);
    let unknown2 = decode_raw_psbt(&create(&key2, &value, &[])).unwrap();
    // "The explicit PSBT_GLOBAL_VERSION=0 encoding is equivalent to omitting the version field, and both accepted v0
    // encodings can be merged."
    let explicit = create(&key2, &value, &[record(0xfb, &[], &[0; 4])]);
    let explicit = decode_raw_psbt(&explicit).unwrap();
    for other in [unknown2, explicit] {
        let merged = combined(&[unknown.clone(), other]);
        assert_eq!(merged.inputs[0].unknown[&key], value);
        assert_eq!(merged.inputs[0].unknown[&key2], value);
    }
}

/// "PSBTs not compatible (different transactions)" (`core:test/functional/rpc_psbt.py:1572-1580`), and whatever else makes
/// another transaction.
#[test]
fn different_transactions() {
    let base = aa_transaction();
    let made = |change: fn(&mut Transaction)| {
        let mut transaction = base.clone();
        change(&mut transaction);
        transaction
    };
    let same = |a: &PartiallySignedTransaction, b: &PartiallySignedTransaction| {
        let result = combine_psbts(&[a.clone(), b.clone()]);
        // What does not merge is left as it was.
        let mut own = a.clone();
        let merged = own.merge(b);
        assert_eq!(result.is_some(), merged);
        assert!(merged || own == *a);
        merged
    };
    let changes: [fn(&mut Transaction); 7] = [
        |tx| tx.version = 1,
        |tx| tx.lock_time = 1,
        |tx| tx.inputs[0].prevout.index = 1,
        |tx| tx.inputs[0].prevout.txid = Txid([0xab; 32]),
        |tx| tx.outputs[0].value = 1,
        |tx| tx.outputs[0].script_pub_key = vec![0x51].into(),
        |tx| tx.outputs.push(tx.outputs[0].clone()),
    ];
    for version in [PsbtVersion::V0, PsbtVersion::V2] {
        let own = PartiallySignedTransaction::new(&base, version);
        assert!(same(&own, &own));
        for change in changes {
            let other = PartiallySignedTransaction::new(&made(change), version);
            assert!(!same(&own, &other));
            assert!(!same(&other, &own));
        }
        // A script is no part of the unsigned transaction.
        let signed = made(|tx| tx.inputs[0].script_sig = vec![0x51].into());
        assert!(PartiallySignedTransaction::new(&signed, version) == own);
        // A sequence number is one in version 0 alone (`core:src/psbt.cpp:153-157`).
        let sequence = made(|tx| tx.inputs[0].sequence = 9);
        let sequence = PartiallySignedTransaction::new(&sequence, version);
        assert_eq!(same(&own, &sequence), version == PsbtVersion::V2);
        // The first one's is kept, and one that is missing comes from the other.
        if version == PsbtVersion::V2 {
            let mut none = own.clone();
            none.inputs[0].sequence = None;
            let kept = |psbts: &[PartiallySignedTransaction]| {
                combine_psbts(psbts).unwrap().inputs[0].sequence
            };
            assert_eq!(kept(&[own.clone(), sequence.clone()]), Some(0));
            assert_eq!(kept(&[sequence.clone(), own.clone()]), Some(9));
            assert_eq!(kept(&[none, sequence, own.clone()]), Some(9));
        }
        // All of them have to go together.
        assert!(combine_psbts(&[]).is_none());
        assert!(combine_psbts(std::slice::from_ref(&own)) == Some(own.clone()));
        let other = PartiallySignedTransaction::new(&made(changes[0]), version);
        assert!(combine_psbts(&[own.clone(), own, other]).is_none());
    }
    // One transaction and two versions.
    let zero = PartiallySignedTransaction::new(&base, PsbtVersion::V0);
    let two = PartiallySignedTransaction::new(&base, PsbtVersion::V2);
    assert_eq!(zero.unique_id(), two.unique_id());
    assert!(!same(&zero, &two));
    assert!(!same(&two, &zero));
}

/// `GetUniqueID` is the identifier of the transaction, in version 2 with the sequence numbers 0.
#[test]
fn unique_ids() {
    let mut transaction = transaction();
    let zero = PartiallySignedTransaction::new(&transaction, PsbtVersion::V0);
    let two = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
    assert_eq!(zero.unique_id(), Some(transaction.txid()));
    transaction.inputs[0].sequence = 0;
    assert_eq!(two.unique_id(), Some(transaction.txid()));
    // That is what is hashed, and not what is made.
    assert_eq!(two.unsigned_tx().unwrap().inputs[0].sequence, 0xffff_fffd);
}

/// The flags, for many pairs.
#[test]
fn modifiable_flags() {
    let base = PartiallySignedTransaction::new(&transaction(), PsbtVersion::V2);
    let merged = |own: Option<u8>, other: Option<u8>| {
        let with = |flags: Option<u8>| {
            let mut psbt = base.clone();
            psbt.tx_modifiable = flags.map(TxModifiable);
            psbt
        };
        let mut own = with(own);
        assert!(own.merge(&with(other)));
        own.tx_modifiable.map(|flags| flags.0)
    };
    assert_eq!(merged(None, None), None);
    for own in 0..=255u8 {
        // One without flags has none set.
        assert_eq!(merged(Some(own), None), Some(own & 4));
        assert_eq!(merged(None, Some(own)), Some(own & 4));
        for other in [0, 1, 2, 3, 4, 5, 6, 7, 8, 0x80, 0xfb, 0xff, own] {
            let expected = (0..8)
                .filter(|bit| {
                    let (own, other) = ((own >> bit) & 1 == 1, (other >> bit) & 1 == 1);
                    match bit {
                        2 => own || other,
                        _ => own && other,
                    }
                })
                .fold(0, |flags, bit| flags | (1 << bit));
            assert_eq!(merged(Some(own), Some(other)), Some(expected));
        }
    }
}

/// The lock time of the transaction is what has to agree: without a requirement the fallback, which is 0 if there is none.
#[test]
fn fallback_lock_times() {
    let with = |fallback: Option<u32>, required: Option<u32>| {
        let mut psbt = PartiallySignedTransaction::new(&transaction(), PsbtVersion::V2);
        psbt.fallback_locktime = fallback;
        psbt.inputs[0].height_locktime = required;
        psbt
    };
    let merged = |mut own: PartiallySignedTransaction, other: &PartiallySignedTransaction| {
        own.merge(other).then_some(own.fallback_locktime)
    };
    assert_eq!(
        merged(with(None, None), &with(Some(0), None)),
        Some(Some(0))
    );
    assert_eq!(
        merged(with(Some(0), None), &with(None, None)),
        Some(Some(0))
    );
    assert_eq!(merged(with(None, None), &with(Some(1), None)), None);
    assert_eq!(merged(with(Some(2), None), &with(Some(1), None)), None);
    // With a requirement it does not count.
    assert_eq!(
        merged(with(None, Some(5)), &with(Some(1), Some(5))),
        Some(Some(1))
    );
    assert_eq!(
        merged(with(Some(2), Some(5)), &with(Some(1), Some(5))),
        Some(Some(2))
    );
    assert_eq!(merged(with(None, Some(5)), &with(None, Some(6))), None);
    // And here the requirement is in one of them alone, and is taken from it.
    let mut own = with(Some(5), None);
    assert!(own.merge(&with(Some(5), Some(5))));
    assert_eq!(own.inputs[0].height_locktime, Some(5));
    assert!(own.merge(&with(None, Some(5))));
}

/// `RemoveUnnecessaryTransactions`.
#[test]
fn unnecessary_transactions() {
    let program = |version: u8| {
        let mut script = vec![version, 32];
        script.extend_from_slice(&[7; 32]);
        Script::from(script)
    };
    let (taproot, future, version_0) = (program(0x51), program(0x60), program(0x00));
    let pay_to_anchor = Script::from(vec![0x51, 2, 0x4e, 0x73]);
    let empty = Script::new();
    let kept = |scripts: &[Option<&Script>], sighash_type: Option<i32>| {
        let mut transaction = transaction();
        transaction.inputs = vec![transaction.inputs[0].clone(); scripts.len()];
        let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
        let shared = std::sync::Arc::new(transaction);
        for (input, script) in psbt.inputs.iter_mut().zip(scripts) {
            input.non_witness_utxo = Some(shared.clone());
            if let Some(script) = script {
                input.witness_utxo = TxOut {
                    value: 0,
                    script_pub_key: (*script).clone(),
                };
            }
        }
        if let Some(input) = psbt.inputs.last_mut() {
            input.sighash_type = sighash_type;
        }
        remove_unnecessary_transactions(&mut psbt);
        let kept = psbt
            .inputs
            .iter()
            .filter(|input| input.non_witness_utxo.is_some())
            .count();
        assert!(kept == 0 || kept == scripts.len());
        kept > 0
    };
    assert!(!kept(&[], None));
    assert!(!kept(&[Some(&taproot)], None));
    assert!(!kept(
        &[Some(&taproot), Some(&future), Some(&pay_to_anchor)],
        None
    ));
    assert!(kept(&[Some(&taproot), Some(&version_0)], None));
    assert!(kept(&[Some(&version_0), Some(&taproot)], None));
    assert!(kept(&[Some(&taproot), None], None));
    assert!(kept(&[None, Some(&taproot)], None));
    assert!(kept(&[Some(&empty)], None));
    assert!(!kept(&[Some(&taproot)], Some(0)));
    assert!(!kept(&[Some(&taproot)], Some(3)));
    assert!(kept(&[Some(&taproot)], Some(0x81)));
    assert!(kept(&[Some(&taproot)], Some(-1)));
}

/// `CountPSBTUnsignedInputs` and what is made of the final scripts.
#[test]
fn unsigned_inputs_and_final_scripts() {
    let mut transaction = transaction();
    transaction.inputs = vec![transaction.inputs[0].clone(); 3];
    for (index, input) in transaction.inputs.iter_mut().enumerate() {
        input.prevout.index = u32::try_from(index).unwrap();
    }
    let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
    assert_eq!(count_unsigned_inputs(&psbt), 3);
    assert!(psbt.tx_with_final_scripts() == Some(transaction.clone()));
    psbt.inputs[0].final_script_sig = vec![0x51].into();
    psbt.inputs[2].final_script_witness = vec![vec![1]];
    // No final script, so not counted as one.
    psbt.inputs[1].tap_key_sig = vec![1; 64];
    assert_eq!(count_unsigned_inputs(&psbt), 1);
    transaction.inputs[0].script_sig = vec![0x51].into();
    transaction.inputs[2].witness = vec![vec![1]];
    assert!(psbt.tx_with_final_scripts() == Some(transaction));
    psbt.inputs[0].time_locktime = Some(500_000_000);
    psbt.inputs[1].height_locktime = Some(1);
    assert!(psbt.tx_with_final_scripts().is_none());
    assert!(precompute_psbt_data(&psbt).is_none());
}

/// Final scripts, lock times and sequence numbers, which the property tests of merging leave out.
#[test]
fn an_input_with_nothing_takes_everything() {
    let empty = PsbtInput::new(PsbtVersion::V2, Txid([1; 32]), 0, None);
    let mut full = empty.clone();
    full.final_script_sig = vec![0x51].into();
    full.final_script_witness = vec![vec![2]];
    full.time_locktime = Some(500_000_000);
    full.height_locktime = Some(7);
    full.sequence = Some(8);
    let mut own = empty.clone();
    own.merge(&full);
    assert!(own == full);
    // And one that has something keeps it.
    let mut other = full.clone();
    other.final_script_sig = vec![0x52].into();
    other.final_script_witness = vec![vec![3]];
    other.time_locktime = Some(500_000_001);
    other.height_locktime = Some(8);
    other.sequence = Some(9);
    own.merge(&other);
    assert!(own == full);
    own.merge(&empty);
    assert!(own == full);
}
