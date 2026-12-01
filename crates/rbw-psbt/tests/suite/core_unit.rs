//! `src/test/psbt_tests.cpp`: the cases that need no signing provider (`core:src/test/psbt_tests.cpp:51-229`).
//!
//! Not here: `update_psbt_output_*` (`:263-314`), which call `UpdatePSBTOutput` with keys from a descriptor.

use rbw_keys::pubkey::PubKey;
use rbw_keys::signature_data::SigPair;
use rbw_keys::{OutPoint, Script, Transaction, TxIn, TxOut, Txid, XOnlyPubKey};
use rbw_psbt::{
    PartiallySignedTransaction, PsbtInput, PsbtOutput, PsbtProprietary, PsbtVersion, TxModifiable,
    decode_base64_psbt,
};

use crate::rng::Rng;

const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// `psbt2_timelock_test` (`core:src/test/psbt_tests.cpp:51-64`).
#[test]
fn psbt2_timelock_test() {
    let check = |base64: &str, expected: Option<u32>| {
        let psbt = decode_base64_psbt(base64).unwrap();
        assert_eq!(psbt.compute_time_lock(), expected);
        assert_eq!(
            psbt.unsigned_tx().map(|transaction| transaction.lock_time),
            expected
        );
        // Without a transaction there is no identifier, and nothing merges.
        assert_eq!(psbt.unique_id().is_some(), expected.is_some());
        assert_eq!(psbt.clone().merge(&psbt), expected.is_some());
        // It can be written all the same.
        assert_eq!(psbt.to_base64().unwrap(), base64);
    };
    check(
        "cHNidP8BAgQCAAAAAQQBAQEFAQIB+wQCAAAAAAEOIAsK2SFBnByHGXNdctxzn56p4GONH+TB7vD5lECEgV/IAQ8EAAAAAAABAwgACK8vAAAAAAEEFgAUxDD2TEdW2jENvRoIVXLvKZkmJywAAQMIi73rCwAAAAABBBYAFE3Rk6yWSlasG54cyoRU/i9HT4UTAA==",
        Some(0),
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAAAAQ4gOhs7PIN9ZInqejHY5sfdUDwAG+8+BpWOdXSAjWjKeKUBDwQAAAAAAAEDCE+TNXcAAAAAAQQWABQLE1LKzQPPaqG388jWOIZxs0peEQA=",
        Some(0),
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEgQQJwAAAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAABAwhPkzV3AAAAAAEEFgAUCxNSys0Dz2qht/PI1jiGcbNKXhEA",
        Some(10_000),
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEgQQJwAAAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAESBCgjAAAAAQMIT5M1dwAAAAABBBYAFAsTUsrNA89qobfzyNY4hnGzSl4RAA==",
        Some(10_000),
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEgQQJwAAAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAERBIyNxGIBEgQoIwAAAAEDCE+TNXcAAAAAAQQWABQLE1LKzQPPaqG388jWOIZxs0peEQA=",
        Some(10_000),
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEQSLjcRiARIEECcAAAABDiA6Gzs8g31kiep6Mdjmx91QPAAb7z4GlY51dICNaMp4pQEPBAAAAAABEQSMjcRiARIEKCMAAAABAwhPkzV3AAAAAAEEFgAUCxNSys0Dz2qht/PI1jiGcbNKXhEA",
        Some(10_000),
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEQSLjcRiAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAERBIyNxGIBEgQoIwAAAAEDCE+TNXcAAAAAAQQWABQLE1LKzQPPaqG388jWOIZxs0peEQA=",
        Some(1_657_048_460),
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEQSLjcRiARIEECcAAAABDiA6Gzs8g31kiep6Mdjmx91QPAAb7z4GlY51dICNaMp4pQEPBAAAAAABEQSMjcRiAAEDCE+TNXcAAAAAAQQWABQLE1LKzQPPaqG388jWOIZxs0peEQA=",
        Some(1_657_048_460),
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAAAAQ4gOhs7PIN9ZInqejHY5sfdUDwAG+8+BpWOdXSAjWjKeKUBDwQAAAAAAREEjI3EYgABAwhPkzV3AAAAAAEEFgAUCxNSys0Dz2qht/PI1jiGcbNKXhEA",
        Some(1_657_048_460),
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEgQQJwAAAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAERBIyNxGIAAQMIT5M1dwAAAAABBBYAFAsTUsrNA89qobfzyNY4hnGzSl4RAA==",
        None,
    );
    check(
        "cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiA6Gzs8g31kiep6Mdjmx91QPAAb7z4GlY51dICNaMp4pQEPBAAAAAABEQSMjcRiAAEOIA91jb+9TafBbIozCcPIHhEA9WHqZG21sBdSxIXhvd6fAQ8EAQAAAAESBBAnAAAAAQMIT5M1dwAAAAABBBYAFAsTUsrNA89qobfzyNY4hnGzSl4RAA==",
        None,
    );
}

/// `psbt2_addinput` (`core:src/test/psbt_tests.cpp:66-163`).
#[test]
fn psbt2_addinput() {
    let mut rng = Rng::new(1);
    let mut new_input = |version| PsbtInput::new(version, Txid(rng.array()), 0, None);

    let mut psbt = PartiallySignedTransaction::new(&Transaction::default(), PsbtVersion::V2);
    psbt.tx_modifiable = Some(TxModifiable(TxModifiable::INPUTS));
    assert_eq!(psbt.inputs.len(), 0);

    // Same PSBT version is required
    assert!(!psbt.add_input(new_input(PsbtVersion::V0)));
    assert_eq!(psbt.inputs.len(), 0);
    let input = new_input(PsbtVersion::V2);
    assert!(psbt.add_input(input.clone()));
    assert_eq!(psbt.inputs.len(), 1);

    // Duplicates are not allowed
    assert!(!psbt.add_input(input));
    assert_eq!(psbt.inputs.len(), 1);

    // Input with a unique txid is allowed
    assert!(psbt.add_input(new_input(PsbtVersion::V2)));
    assert_eq!(psbt.inputs.len(), 2);

    // Disabling inputs modifiable flag prevents adding new inputs
    psbt.tx_modifiable = Some(TxModifiable(0));
    assert!(!psbt.add_input(new_input(PsbtVersion::V2)));
    assert_eq!(psbt.inputs.len(), 2);
    psbt.tx_modifiable = Some(TxModifiable(TxModifiable::INPUTS));

    // Make sure that timelock compatibility checks are working
    // No previous required timelocks, new input with both height and time timelocks is allowed
    let mut input = new_input(PsbtVersion::V2);
    input.time_locktime = Some(LOCKTIME_THRESHOLD);
    input.height_locktime = Some(100);
    assert!(psbt.add_input(input));
    assert_eq!(psbt.inputs.len(), 3);

    // Input with only a time timelock is allowed
    let mut input = new_input(PsbtVersion::V2);
    input.time_locktime = Some(LOCKTIME_THRESHOLD + 1);
    assert!(psbt.add_input(input));
    assert_eq!(psbt.inputs.len(), 4);

    // Input with only a height timelock is not allowed because of previous
    let mut input = new_input(PsbtVersion::V2);
    input.height_locktime = Some(100);
    assert!(!psbt.add_input(input));
    assert_eq!(psbt.inputs.len(), 4);

    // Adding an input that already has a signature is allowed
    let mut input = new_input(PsbtVersion::V2);
    input.final_script_sig = Script::new().int(1);
    assert!(psbt.add_input(input.clone()));
    assert_eq!(psbt.inputs.len(), 5);

    // "Same thing, but with other things that have signatures". Core's test adds the same input again, so that it is
    // refused as a duplicate; what it looks at is done below.
    input.final_script_sig = Script::new();
    input.final_script_witness.push(Vec::new());
    assert!(!psbt.add_input(input.clone()));
    assert_eq!(psbt.inputs.len(), 5);

    // Adding an input that changes the timelock is no longer allowed
    let mut later = new_input(PsbtVersion::V2);
    later.time_locktime = Some(LOCKTIME_THRESHOLD + 2);
    assert!(!psbt.add_input(later.clone()));
    assert_eq!(psbt.inputs.len(), 5);

    // Ours: each thing that is a signature has that effect, and nothing else has.
    type Sign = fn(&mut PsbtInput);
    let signed: [Sign; 6] = [
        |input| input.final_script_sig = Script::new().int(1),
        |input| input.final_script_witness = vec![Vec::new()],
        |input| {
            let pair = SigPair {
                pub_key: PubKey::default(),
                signature: Vec::new(),
            };
            input.partial_sigs.insert(pair.pub_key.id(), pair);
        },
        |input| input.tap_key_sig.push(0),
        |input| {
            input
                .tap_script_sigs
                .insert((XOnlyPubKey::default(), [0; 32]), Vec::new());
        },
        |input| {
            input
                .musig2_partial_sigs
                .insert((PubKey::default(), [0; 32]), Default::default());
        },
    ];
    for sign in signed {
        let mut psbt = psbt.clone();
        psbt.inputs[4].final_script_sig = Script::new();
        assert!(psbt.clone().add_input(later.clone()));
        sign(&mut psbt.inputs[4]);
        assert!(psbt.inputs[4].has_signatures());
        assert!(!psbt.clone().add_input(later.clone()));
        // One that leaves the lock time as it is may come in.
        let mut same = new_input(PsbtVersion::V2);
        same.time_locktime = Some(LOCKTIME_THRESHOLD);
        assert!(psbt.add_input(same));
    }
    let mut unsigned = new_input(PsbtVersion::V2);
    unsigned.sighash_type = Some(1);
    unsigned.redeem_script = vec![0x51].into();
    unsigned
        .musig2_pub_nonces
        .insert((PubKey::default(), [0; 32]), Default::default());
    assert!(!unsigned.has_signatures());
}

/// Ours: the lock time as `AddInput` computes it, against `ComputeTimeLock` of what it made, over all short lists of
/// requirements.
#[test]
fn adding_inputs_keeps_the_transaction_possible() {
    let requirements = [
        (None, None),
        (Some(LOCKTIME_THRESHOLD + 5), None),
        (Some(LOCKTIME_THRESHOLD), None),
        (None, Some(9)),
        (Some(LOCKTIME_THRESHOLD + 9), Some(3)),
    ];
    let mut refused = 0;
    for mut number in 0..5usize.pow(4) {
        let mut psbt = PartiallySignedTransaction::new(
            &Transaction {
                lock_time: 77,
                ..Transaction::default()
            },
            PsbtVersion::V2,
        );
        psbt.tx_modifiable = Some(TxModifiable(TxModifiable::INPUTS));
        for index in 0..4 {
            let (time, height) = requirements[number % 5];
            number /= 5;
            let mut input = PsbtInput::new(PsbtVersion::V2, Txid([1; 32]), index, None);
            input.time_locktime = time;
            input.height_locktime = height;
            // The same without the function.
            let mut whole = psbt.clone();
            whole.inputs.push(input.clone());
            let possible = whole.compute_time_lock().is_some();
            let before = psbt.inputs.len();
            let added = psbt.add_input(input);
            assert_eq!(added, possible, "{time:?} {height:?}");
            assert_eq!(psbt.inputs.len(), before + usize::from(added));
            refused += usize::from(!added);
            let lock_time = psbt.compute_time_lock().unwrap();
            let required = |of: fn(&PsbtInput) -> Option<u32>| {
                let all: Vec<_> = psbt.inputs.iter().filter_map(of).collect();
                // Possible for all that have a requirement at all.
                let needed = psbt
                    .inputs
                    .iter()
                    .filter(|input| {
                        input.time_locktime.is_some() || input.height_locktime.is_some()
                    })
                    .count();
                (all.len() == needed)
                    .then(|| all.into_iter().max())
                    .flatten()
            };
            let expected = required(|input| input.height_locktime)
                .or(required(|input| input.time_locktime))
                .unwrap_or(77);
            assert_eq!(lock_time, expected);
        }
    }
    assert!(refused > 0);
}

/// `psbt2_addoutput` (`core:src/test/psbt_tests.cpp:165-190`).
#[test]
fn psbt2_addoutput() {
    let new_output = |version| PsbtOutput::new(version, 1, Script::new());
    let mut psbt = PartiallySignedTransaction::new(&Transaction::default(), PsbtVersion::V2);
    psbt.tx_modifiable = Some(TxModifiable(TxModifiable::OUTPUTS));
    assert_eq!(psbt.outputs.len(), 0);

    // Same PSBT version is required
    assert!(!psbt.add_output(new_output(PsbtVersion::V0)));
    assert_eq!(psbt.outputs.len(), 0);
    assert!(psbt.add_output(new_output(PsbtVersion::V2)));
    assert_eq!(psbt.outputs.len(), 1);

    // Disabling outputs modifiable flag prevents adding new outputs
    psbt.tx_modifiable = Some(TxModifiable(0));
    assert!(!psbt.add_output(new_output(PsbtVersion::V2)));
    assert_eq!(psbt.outputs.len(), 1);
    psbt.tx_modifiable = Some(TxModifiable(TxModifiable::OUTPUTS));
    assert!(psbt.add_output(new_output(PsbtVersion::V2)));
    assert_eq!(psbt.outputs.len(), 2);

    // Ours: no flags at all, and the flag of the inputs.
    for flags in [None, Some(TxModifiable(TxModifiable::INPUTS))] {
        psbt.tx_modifiable = flags;
        assert!(!psbt.add_output(new_output(PsbtVersion::V2)));
    }
    psbt.tx_modifiable = Some(TxModifiable(TxModifiable::OUTPUTS));
    assert!(!psbt.add_input(PsbtInput::new(PsbtVersion::V2, Txid([1; 32]), 0, None)));
}

/// Ours: version 0, where nothing says what may be changed and an input comes without its signatures
/// (`core:src/psbt.cpp:177-184`, `:251-255`).
#[test]
fn adding_to_version_0() {
    let mut psbt = PartiallySignedTransaction::new(&Transaction::default(), PsbtVersion::V0);
    let mut input = PsbtInput::new(PsbtVersion::V0, Txid([1; 32]), 0, Some(5));
    input.final_script_sig = vec![0x51].into();
    input.final_script_witness = vec![vec![1]];
    input.partial_sigs.insert(
        PubKey::default().id(),
        SigPair {
            pub_key: PubKey::default(),
            signature: vec![1],
        },
    );
    input.tap_key_sig = vec![1; 64];
    input.redeem_script = vec![0x52].into();
    assert!(psbt.add_input(input.clone()));
    assert!(!psbt.add_input(input));
    assert!(!psbt.add_input(PsbtInput::new(PsbtVersion::V2, Txid([2; 32]), 0, None)));
    assert!(psbt.add_input(PsbtInput::new(PsbtVersion::V0, Txid([1; 32]), 1, None)));
    assert!(psbt.add_output(PsbtOutput::new(PsbtVersion::V0, 5, Script::new())));
    assert!(!psbt.add_output(PsbtOutput::new(PsbtVersion::V2, 5, Script::new())));
    assert_eq!((psbt.inputs.len(), psbt.outputs.len()), (2, 1));
    let added = &psbt.inputs[0];
    assert!(!added.is_signed() && added.partial_sigs.is_empty());
    // Core leaves the taproot signature.
    assert_eq!(added.tap_key_sig.len(), 64);
    assert_eq!(added.redeem_script, vec![0x52].into());
    // An input without a sequence number has the final one.
    let sequences: Vec<u32> = psbt
        .unsigned_tx()
        .unwrap()
        .inputs
        .iter()
        .map(|input| input.sequence)
        .collect();
    assert_eq!(sequences, [5, 0xffff_ffff]);
}

/// `merge_proprietary_fields` (`core:src/test/psbt_tests.cpp:192-229`).
#[test]
fn merge_proprietary_fields() {
    let proprietary = |subtype, key, value| PsbtProprietary {
        subtype,
        identifier: b"psbt".to_vec(),
        key: vec![key],
        value: vec![value],
    };
    let transaction = Transaction {
        inputs: vec![TxIn {
            prevout: OutPoint::default(),
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 0,
            script_pub_key: Script::new(),
        }],
        ..Transaction::default()
    };
    let mut left = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
    let mut right = left.clone();

    let left_prop = proprietary(1, 0x01, 0xaa);
    let right_prop = proprietary(2, 0x02, 0xbb);
    left.proprietary.insert(left_prop.clone());
    left.inputs[0].proprietary.insert(left_prop.clone());
    left.outputs[0].proprietary.insert(left_prop);
    right.proprietary.insert(right_prop.clone());
    right.inputs[0].proprietary.insert(right_prop.clone());
    right.outputs[0].proprietary.insert(right_prop.clone());

    assert!(left.merge(&right));

    for set in [
        &left.proprietary,
        &left.inputs[0].proprietary,
        &left.outputs[0].proprietary,
    ] {
        assert_eq!(set.len(), 2);
        assert_eq!(set.get(&right_prop).unwrap().value, right_prop.value);
    }

    // Ours: of two with one key the first stays, whatever else is in them.
    let mut other = left.clone();
    other.proprietary = [proprietary(9, 0x01, 0xcc)].into();
    assert!(left.merge(&other));
    let kept = left.proprietary.first().unwrap();
    assert_eq!((kept.subtype, kept.value.as_slice()), (1, &[0xaa][..]));
}
