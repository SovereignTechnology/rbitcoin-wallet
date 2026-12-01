//! Hash types: each with each kind of script, and how a PSBT handles them.

use std::collections::BTreeMap;

use rbw_keys::TxOut;
use rbw_keys::sighash::{SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE};
use rbw_psbt::{PartiallySignedTransaction, PsbtError, PsbtVersion, precompute_psbt_data};
use rbw_sign::{PsbtFillOptions, SignOptions, sign_psbt_input, sign_transaction};

use crate::common::verify;
use crate::kinds::{KINDS, LEAVES, all_kinds};

const ALL: i32 = SIGHASH_ALL as i32;

#[test]
fn each_with_each() {
    let texts: Vec<&str> = KINDS.iter().chain(LEAVES).copied().collect();
    for base in [SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE] {
        for hash_type in [base, base | SIGHASH_ANYONECANPAY] {
            let (mut transaction, coins, provider) = all_kinds(&texts);
            // `SIGHASH_SINGLE` needs an output for each input.
            let output = transaction.outputs[0].clone();
            transaction.outputs = vec![output; texts.len()];
            let mut errors = BTreeMap::new();
            let options = SignOptions::new(i32::from(hash_type));
            let complete =
                sign_transaction(&mut transaction, &provider, &coins, options, &mut errors);
            assert!(complete, "{hash_type} {errors:?}");
            for (text, verified) in texts.iter().zip(verify(&transaction, &coins)) {
                assert_eq!(verified, Ok(()), "{hash_type} {text}");
            }

            // What the signatures do not sign can change, and what they sign cannot.
            let mut other = transaction.clone();
            other.outputs[0].value += 1;
            let expected = match base {
                SIGHASH_ALL => vec![false; texts.len()],
                SIGHASH_NONE => vec![true; texts.len()],
                _ => (0..texts.len()).map(|index| index != 0).collect(),
            };
            let found: Vec<bool> = verify(&other, &coins).iter().map(Result::is_ok).collect();
            assert_eq!(found, expected, "{hash_type}");
            let mut fewer = transaction.clone();
            fewer.inputs.truncate(1);
            let alone = hash_type & SIGHASH_ANYONECANPAY != 0;
            assert_eq!(verify(&fewer, &coins)[0].is_ok(), alone, "{hash_type}");
        }
    }
}

/// `DEFAULT` is `ALL` where there is no taproot, and no hash type in a signature where there is.
#[test]
fn default() {
    let sign = |text: &str, hash_type: i32| {
        let (mut transaction, coins, provider) = all_kinds(&[text]);
        let options = SignOptions::new(hash_type);
        let complete = sign_transaction(
            &mut transaction,
            &provider,
            &coins,
            options,
            &mut BTreeMap::new(),
        );
        assert!(complete, "{text}");
        transaction
    };
    for text in KINDS {
        let taproot = text.contains("tr(");
        assert_eq!(sign(text, 0) == sign(text, ALL), !taproot, "{text}");
        if taproot {
            assert_eq!(sign(text, 0).inputs[0].witness[0].len(), 64);
            assert_eq!(sign(text, ALL).inputs[0].witness[0].len(), 65);
        }
    }
}

/// A PSBT with one input of a kind, whose output is known.
fn psbt(
    text: &str,
) -> (
    PartiallySignedTransaction,
    rbw_descriptor::FlatSigningProvider,
) {
    let (transaction, coins, provider) = all_kinds(&[text]);
    let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V0);
    let output: &TxOut = &coins[&transaction.inputs[0].prevout];
    psbt.inputs[0].witness_utxo = output.clone();
    (psbt, provider)
}

fn sign(
    psbt: &mut PartiallySignedTransaction,
    provider: &rbw_descriptor::FlatSigningProvider,
    sighash_type: Option<i32>,
) -> Result<(), PsbtError> {
    let data = precompute_psbt_data(psbt).unwrap();
    let options = PsbtFillOptions {
        sighash_type,
        finalize: false,
        ..PsbtFillOptions::default()
    };
    sign_psbt_input(provider, psbt, 0, Some(&data), &options, None)
}

/// `core:src/psbt.cpp:684-702`: which hash type is written into a PSBT.
#[test]
fn written() {
    for (text, asked, written) in [
        ("wpkh($0)", None, None),
        ("wpkh($0)", Some(0), None),
        ("wpkh($0)", Some(ALL), None),
        ("wpkh($0)", Some(2), Some(2)),
        ("wpkh($0)", Some(0x81), Some(0x81)),
        ("tr($0)", None, None),
        ("tr($0)", Some(0), None),
        ("tr($0)", Some(ALL), Some(ALL)),
        ("tr($0)", Some(3), Some(3)),
        ("tr($H,pk($0))", Some(0x83), Some(0x83)),
    ] {
        let (mut psbt, provider) = psbt(text);
        assert_eq!(
            sign(&mut psbt, &provider, asked),
            Ok(()),
            "{text} {asked:?}"
        );
        assert_eq!(psbt.inputs[0].sighash_type, written, "{text} {asked:?}");
        // A second time with the same is fine.
        assert_eq!(
            sign(&mut psbt, &provider, asked),
            Ok(()),
            "{text} {asked:?}"
        );
    }
}

/// "Check all existing signatures use the sighash type" (`core:src/psbt.cpp:704-722`), and the one that the PSBT names.
#[test]
fn mismatch() {
    let mismatch = Err(PsbtError::SighashMismatch);
    for text in ["wpkh($0)", "tr($0)", "tr($H,pk($0))"] {
        let taproot = text.contains("tr(");
        // The PSBT names one.
        let (mut named, provider) = psbt(text);
        named.inputs[0].sighash_type = Some(2);
        assert_eq!(sign(&mut named, &provider, Some(3)), mismatch, "{text}");
        assert_eq!(sign(&mut named, &provider, None), mismatch, "{text}");
        assert_eq!(sign(&mut named, &provider, Some(2)), Ok(()), "{text}");

        // It has a signature of one.
        let (mut signed, provider) = psbt(text);
        assert_eq!(sign(&mut signed, &provider, Some(ALL)), Ok(()));
        signed.inputs[0].sighash_type = None;
        assert_eq!(sign(&mut signed, &provider, Some(2)), mismatch, "{text}");
        // As in Core, the PSBT names the wrong one now.
        assert_eq!(signed.inputs[0].sighash_type, Some(2));
        signed.inputs[0].sighash_type = None;
        assert_eq!(sign(&mut signed, &provider, Some(ALL)), Ok(()), "{text}");
        signed.inputs[0].sighash_type = None;
        let default = sign(&mut signed, &provider, None);
        assert_eq!(default, if taproot { mismatch } else { Ok(()) }, "{text}");

        let (mut signed, provider) = psbt(text);
        assert_eq!(sign(&mut signed, &provider, None), Ok(()));
        let all = sign(&mut signed, &provider, Some(ALL));
        assert_eq!(all, if taproot { mismatch } else { Ok(()) }, "{text}");
    }
    // An ECDSA signature of no bytes has no hash type.
    let (mut empty, provider) = psbt("wpkh($0)");
    sign(&mut empty, &provider, None).unwrap();
    for pair in empty.inputs[0].partial_sigs.values_mut() {
        pair.signature.clear();
    }
    assert_eq!(sign(&mut empty, &provider, None), mismatch);
}
