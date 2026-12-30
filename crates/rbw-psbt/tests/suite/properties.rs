//! What holds for every PSBT, and that nothing panics.

use std::collections::BTreeMap;

use rbw_coreutil::decode_base64;
use rbw_psbt::{
    PartiallySignedTransaction, PsbtVersion, TxModifiable, analyze_psbt, combine_psbts,
    count_unsigned_inputs, decode_raw_psbt, precompute_psbt_data, remove_unnecessary_transactions,
};

use crate::analysis::Told;
use crate::canonical::{Record, canonical, join, maps};
use crate::random::Generator;
use crate::rng::Rng;
use crate::signature_data::{assert_input_round_trip, assert_output_round_trip};
use crate::vectors::valid;

const VERSIONS: [PsbtVersion; 2] = [PsbtVersion::V0, PsbtVersion::V2];

/// Everything that can be done with a PSBT that was read. Core's fuzz target does the same (`core:src/test/fuzz/psbt.cpp`).
fn exercise(psbt: &PartiallySignedTransaction) {
    let written = psbt.to_bytes().unwrap();
    let again = decode_raw_psbt(&written).unwrap();
    assert!(again.to_bytes().unwrap() == written);
    assert_eq!(again.version(), psbt.version());

    let transaction = psbt.unsigned_tx();
    assert!(again.unsigned_tx() == transaction);
    assert_eq!(psbt.unique_id().is_some(), transaction.is_some());
    assert_eq!(psbt.compute_time_lock().is_some(), transaction.is_some());
    assert_eq!(precompute_psbt_data(psbt).is_some(), transaction.is_some());
    assert_eq!(
        psbt.tx_with_final_scripts().is_some(),
        transaction.is_some()
    );
    assert!(count_unsigned_inputs(psbt) <= psbt.inputs.len());

    psbt.inputs.iter().for_each(assert_input_round_trip);
    psbt.outputs.iter().for_each(assert_output_round_trip);

    let analysis = analyze_psbt(psbt.clone(), &Told::default());
    assert!(analysis.inputs.is_empty() || analysis.inputs.len() == psbt.inputs.len());

    let combined = combine_psbts(&[psbt.clone(), psbt.clone()]);
    assert_eq!(combined.is_some(), transaction.is_some());
    if let Some(combined) = combined {
        assert!(combined.to_bytes().unwrap() == written);
    }

    let mut changed = psbt.clone();
    remove_unnecessary_transactions(&mut changed);
    changed.tx_modifiable = Some(TxModifiable(3));
    for input in &psbt.inputs {
        let mut input = input.clone();
        assert!(!changed.add_input(input.clone()));
        input.prev_out ^= 0x8000_0000;
        let _ = changed.add_input(input);
    }
    for output in &psbt.outputs {
        assert!(changed.add_output(output.clone()));
    }
    let text = format!("{psbt:?} {:?} {:?}", psbt.inputs, psbt.outputs);
    assert!(text.len() < 200 + 40 * (psbt.inputs.len() + psbt.outputs.len()));
}

fn shuffle<T>(rng: &mut Rng, of: &mut [T]) {
    for index in (1..of.len()).rev() {
        of.swap(index, rng.below(index + 1));
    }
}

#[test]
fn random_psbts_are_read_as_they_were_written() {
    let mut generator = Generator::new(1);
    for round in 0..400 {
        let psbt = generator.psbt(VERSIONS[round % 2]);
        let bytes = psbt.to_bytes().unwrap();
        assert!(decode_raw_psbt(&bytes).unwrap() == psbt);
        assert!(canonical(&bytes) == bytes);
        let mut shuffled = maps(&bytes);
        for map in &mut shuffled {
            shuffle(&mut generator.rng, map);
        }
        let shuffled = decode_raw_psbt(&join(&shuffled)).unwrap();
        assert!(shuffled == psbt);
        assert!(shuffled.to_bytes().unwrap() == bytes);
        exercise(&psbt);
    }
}

/// Combining two is taking the records of the first and those of the second whose keys the first does not have. Only the
/// flags of what may be changed are combined in another way.
#[test]
fn combining_is_the_union_of_the_records() {
    let mut generator = Generator::new(2);
    for round in 0..400 {
        let (first, second) = generator.pair(VERSIONS[round % 2]);
        let mut combined = first.clone();
        assert!(combined.merge(&second));

        let mut expected = maps(&first.to_bytes().unwrap());
        for (map, other) in expected.iter_mut().zip(maps(&second.to_bytes().unwrap())) {
            let mut records: BTreeMap<Vec<u8>, Vec<u8>> = other.into_iter().collect();
            records.extend(std::mem::take(map));
            map.extend(records);
        }
        if let Some(flags) = combined.tx_modifiable {
            let record = expected[0].iter_mut().find(|(key, _)| key == &[6]).unwrap();
            record.1 = vec![flags.0];
        }
        assert!(combined.to_bytes().unwrap() == canonical(&join(&expected)));

        // It is settled then.
        let settled = combined.to_bytes().unwrap();
        let mut again = combined.clone();
        assert!(again.merge(&combined));
        assert!(again.to_bytes().unwrap() == settled);
        exercise(&combined);
    }
}

/// Final scripts in some inputs.
#[test]
fn version_0_and_back() {
    let mut without = 0;
    for seed in 0..500 {
        for version in VERSIONS {
            let psbt = Generator::new(seed).psbt(version);
            let Some(old) = psbt.to_version_0() else {
                assert!(psbt.unsigned_tx().is_none());
                without += 1;
                continue;
            };
            assert!(old.unsigned_tx() == psbt.unsigned_tx());
            let mut back = decode_raw_psbt(&old.to_bytes().unwrap()).unwrap();
            assert_eq!(back.version(), PsbtVersion::V0);
            assert!(back.unsigned_tx() == psbt.unsigned_tx());
            back.take_version_of(&psbt);
            assert_eq!(back.version(), version);
            assert!(back.to_bytes().unwrap() == psbt.to_bytes().unwrap());
        }
    }
    assert!(without < 500);
}

#[test]
fn random_final_psbts_are_stable() {
    let mut generator = Generator::new(3);
    for round in 0..200 {
        let mut psbt = generator.psbt(VERSIONS[round % 2]);
        for input in &mut psbt.inputs {
            if generator.rng.one_in(2) {
                input.final_script_sig = generator.rng.bytes(5).into();
            }
            if generator.rng.one_in(2) {
                let len = generator.rng.below(4);
                input.final_script_witness =
                    (0..1 + len).map(|len| generator.rng.bytes(len)).collect();
            }
        }
        let bytes = psbt.to_bytes().unwrap();
        assert!(canonical(&bytes) == bytes);
        exercise(&psbt);
        exercise(&decode_raw_psbt(&bytes).unwrap());
    }
}

/// Every byte of every valid vector, with its lowest bit changed and with a change that is another one for each byte.
#[test]
fn no_changed_byte_makes_it_panic() {
    let mut rng = Rng::new(4);
    let (mut accepted, mut refused) = (0, 0);
    for base64 in valid() {
        let mut raw = decode_base64(&base64).unwrap();
        for at in 0..raw.len() {
            let byte = raw[at];
            let other = byte ^ (u8::try_from(rng.below(254)).unwrap() + 2);
            for changed in [byte ^ 1, other] {
                raw[at] = changed;
                match decode_raw_psbt(&raw) {
                    Ok(psbt) => {
                        accepted += 1;
                        exercise(&psbt);
                    }
                    Err(error) => {
                        refused += 1;
                        assert!(!format!("{error} {error:?}").is_empty());
                    }
                }
            }
            raw[at] = byte;
        }
    }
    // There were many of both, so both ways were tried.
    assert!(accepted > 1000 && refused > 1000, "{accepted} {refused}");
}

/// A PSBT that stops early is none, wherever it stops.
#[test]
fn no_truncation_is_accepted() {
    for base64 in valid() {
        let raw = decode_base64(&base64).unwrap();
        for len in 0..raw.len() {
            assert!(decode_raw_psbt(&raw[..len]).is_err());
        }
    }
}

/// Changes of whole records, with the lengths right.
#[test]
fn no_changed_record_makes_it_panic() {
    let mut generator = Generator::new(5);
    let (mut accepted, mut refused) = (0, 0);
    for round in 0..4000 {
        let psbt = generator.psbt(VERSIONS[round % 2]);
        let mut changed = maps(&psbt.to_bytes().unwrap());
        let rng = &mut generator.rng;
        for _ in 0..1 + rng.below(3) {
            change(rng, &mut changed);
        }
        match decode_raw_psbt(&join(&changed)) {
            Ok(psbt) => {
                accepted += 1;
                exercise(&psbt);
            }
            Err(error) => {
                refused += 1;
                assert!(!format!("{error} {error:?}").is_empty());
            }
        }
    }
    assert!(accepted > 200 && refused > 200, "{accepted} {refused}");
}

/// One change.
fn change(rng: &mut Rng, maps: &mut [Vec<Record>]) {
    let at = rng.below(maps.len());
    let other = rng.pick(maps).clone();
    let Some(map) = maps.get_mut(at) else { return };
    if rng.one_in(6) && !other.is_empty() {
        // A record of another map, or the same one twice.
        map.push(rng.pick(&other).clone());
        return;
    }
    if map.is_empty() {
        return;
    }
    let record = rng.below(map.len());
    if rng.one_in(6) {
        map.remove(record);
        return;
    }
    let (key, value) = &mut map[record];
    let in_value = rng.one_in(2);
    let bytes = if in_value { value } else { &mut *key };
    match rng.below(5) {
        0 => bytes.truncate(rng.below(bytes.len() + 1)),
        1 => {
            let len = 1 + rng.below(40);
            bytes.extend(rng.bytes(len));
        }
        2 if !bytes.is_empty() => {
            let at = rng.below(bytes.len());
            bytes[at] = rng.array::<1>()[0];
        }
        3 => {
            let len = bytes.len();
            *bytes = rng.bytes(len);
        }
        _ => {
            let at = rng.below(bytes.len() + 1);
            bytes.insert(at, rng.array::<1>()[0]);
        }
    }
    if key.is_empty() {
        // That would be the end of the map.
        key.push(0x1f);
    }
}

#[test]
fn no_bytes_make_it_panic() {
    let mut rng = Rng::new(6);
    for _ in 0..20_000 {
        let mut bytes = b"psbt\xff".to_vec();
        for _ in 0..rng.below(8) {
            // Small lengths, known types.
            let length = u8::try_from(rng.below(40)).unwrap();
            bytes.push(length);
            bytes.push(u8::try_from(rng.below(0x1e)).unwrap());
            let len = rng.below(usize::from(length) + 2);
            bytes.extend(rng.bytes(len));
        }
        if let Ok(psbt) = decode_raw_psbt(&bytes) {
            exercise(&psbt);
        }
    }
}
