//! `test/functional/data/rpc_psbt.json`, as `core:test/functional/rpc_psbt.py:1134-1189` uses it: what is about reading,
//! writing, combining and extracting.
//!
//! The signing of `signer` (`:1164-1171`) and the finalizing of `finalizer` (`:1181-1184`) are in the tests of `rbw-sign`.
//! Here their PSBTs are read and written.

use rbw_coreutil::decode_base64;
use rbw_keys::transaction::{decode_hex_tx, encode_hex_tx};
use rbw_keys::{OutPoint, Transaction, TxIn, TxOut, Txid};
use rbw_psbt::{
    DecodeError, PartiallySignedTransaction, PsbtVersion, combine_psbts, decode_base64_psbt,
    decode_raw_psbt,
};

use crate::canonical::canonical;
use crate::vectors::{load, text, texts, valid};

fn decode(base64: &str) -> PartiallySignedTransaction {
    decode_base64_psbt(base64).unwrap()
}

/// "Invalid PSBTs" (`core:test/functional/rpc_psbt.py:1148-1150`).
#[test]
fn invalid() {
    let vectors = load();
    let invalid = texts(vectors.find_value("invalid"));
    assert_eq!(invalid.len(), 63);
    for (index, base64) in invalid.into_iter().enumerate() {
        let error = decode_base64_psbt(base64).expect_err("an invalid PSBT");
        // Two are not base64 by Core's rule: their lengths are no multiple of four (core:src/util/strencodings.cpp:126).
        // None is refused for what comes after a PSBT that is one.
        if [18, 44].contains(&index) {
            assert!(
                matches!(error, DecodeError::InvalidBase64),
                "{index}: {error}"
            );
        } else {
            assert!(matches!(error, DecodeError::Parse(_)), "{index}: {error}");
        }
    }
}

/// "Invalid PSBTs", those with a text (`core:test/functional/rpc_psbt.py:1151-1153`).
#[test]
fn invalid_with_message() {
    let vectors = load();
    let cases = vectors.find_value("invalid_with_msg").values();
    assert_eq!(cases.len(), 23);
    for (index, case) in cases.iter().enumerate() {
        let [base64, message] = case.values() else {
            panic!("a pair");
        };
        let error = decode_base64_psbt(text(base64)).expect_err("an invalid PSBT");
        let error = error.to_string();
        // Core looks for the text anywhere in the answer. It is where the parser's text starts, in all of them.
        assert!(error.starts_with(text(message)), "{index}: {error}");
        assert!(error.ends_with(": iostream error"), "{index}: {error}");
    }
}

/// "Valid PSBTs" (`core:test/functional/rpc_psbt.py:1155-1157`), and that writing is stable from the first time on, which
/// `core:src/test/fuzz/psbt.cpp:42-50` asserts.
#[test]
fn valid_ones_are_read_and_written() {
    let all = valid();
    // 48 in `valid`, and 19 of the roles.
    assert_eq!(all.len(), 48 + 1 + 12 + 3 + 2 + 1);
    for (index, base64) in all.iter().enumerate() {
        let psbt = decode(base64);
        let once = psbt.to_bytes().unwrap();
        let again = decode_raw_psbt(&once).unwrap();
        assert_eq!(again.to_bytes().unwrap(), once, "{index}");
        // Nothing is after it and nothing is missing.
        let mut longer = once.clone();
        longer.push(0);
        assert_eq!(decode_raw_psbt(&longer), Err(DecodeError::ExtraData));
        assert!(decode_raw_psbt(&once[..once.len() - 1]).is_err());
    }
}

/// Every one is written as `canonical` says, which knows nothing of the crate's code.
#[test]
fn valid_ones_are_written_in_cores_order() {
    for (index, base64) in valid().iter().enumerate() {
        let raw = decode_base64(base64).unwrap();
        let written = decode_raw_psbt(&raw).unwrap().to_bytes().unwrap();
        assert!(written == canonical(&raw), "{index}");
    }
}

/// Which of them are not written byte for byte as they were. In `valid`: those with a previous transaction that has its
/// witnesses (one of these has a version record of 0, too). In `signer`: two whose hash types are after the key paths.
/// What Core itself wrote, the results, comes out as it went in.
#[test]
fn what_core_wrote_is_written_as_it_was() {
    let vectors = load();
    let changed = |base64: &str| decode(base64).to_base64().unwrap() != base64;
    let changed_valid: Vec<usize> = texts(vectors.find_value("valid"))
        .into_iter()
        .enumerate()
        .filter(|(_, base64)| changed(base64))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(changed_valid, [0, 2, 6, 7, 10, 11, 12, 13]);

    let mut changed_roles = Vec::new();
    for (list, members) in [
        ("creator", &["result"][..]),
        ("signer", &["psbt", "result"]),
        ("combiner", &["result"]),
        ("finalizer", &["finalize", "result"]),
        ("extractor", &["extract"]),
    ] {
        for (index, case) in vectors.find_value(list).values().iter().enumerate() {
            for member in members {
                if changed(text(case.find_value(member))) {
                    changed_roles.push((list, *member, index));
                }
            }
        }
    }
    assert_eq!(
        changed_roles,
        [("signer", "psbt", 0), ("signer", "psbt", 1)]
    );
}

/// "Creator Tests" (`core:test/functional/rpc_psbt.py:1159-1162`): `createpsbt` makes a transaction and wraps it.
#[test]
fn creator() {
    let vectors = load();
    for case in vectors.find_value("creator").values() {
        let expected = text(case.find_value("result"));
        let made = decode(expected);
        let mut transaction = Transaction {
            version: 2,
            ..Transaction::default()
        };
        for input in case.find_value("inputs").values() {
            transaction.inputs.push(TxIn {
                prevout: OutPoint {
                    txid: Txid::from_hex(text(input.find_value("txid"))).unwrap(),
                    index: input.find_value("vout").get_int().unwrap(),
                },
                ..TxIn::default()
            });
        }
        // The case gives the outputs as addresses and amounts; their scripts are taken from the result, the amounts
        // are not.
        let outputs = case.find_value("outputs").values();
        assert_eq!(outputs.len(), made.outputs.len());
        for (output, made) in outputs.iter().zip(&made.outputs) {
            let [amount] = output.values() else {
                panic!("one address");
            };
            let amount =
                rbw_keys::amount::parse_amount(std::str::from_utf8(amount.val_bytes()).unwrap())
                    .unwrap();
            transaction.outputs.push(TxOut {
                value: amount,
                script_pub_key: made.script.clone(),
            });
        }
        let psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V0);
        assert_eq!(psbt.to_base64().unwrap(), expected);
    }
}

/// "Combiner test" (`core:test/functional/rpc_psbt.py:1173-1176`).
#[test]
fn combiner() {
    let vectors = load();
    let cases = vectors.find_value("combiner").values();
    assert_eq!(cases.len(), 1);
    for case in cases {
        let parts: Vec<PartiallySignedTransaction> = texts(case.find_value("combine"))
            .into_iter()
            .map(decode)
            .collect();
        assert_eq!(parts.len(), 2);
        let combined = combine_psbts(&parts).unwrap();
        assert_eq!(
            combined.to_base64().unwrap(),
            text(case.find_value("result"))
        );
    }
}

/// "Extractor test" (`core:test/functional/rpc_psbt.py:1186-1189`). Core verifies the scripts first; here they are taken as
/// they are.
#[test]
fn extractor() {
    let vectors = load();
    let cases = vectors.find_value("extractor").values();
    assert_eq!(cases.len(), 1);
    for case in cases {
        let transaction = decode(text(case.find_value("extract")))
            .tx_with_final_scripts()
            .unwrap();
        let expected = text(case.find_value("result"));
        assert_eq!(encode_hex_tx(&transaction), expected);
        assert!(decode_hex_tx(expected, false, true) == Some(transaction));
    }
}
